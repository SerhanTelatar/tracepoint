//! Claude Code native hook adapter.
//!
//! Verified against https://code.claude.com/docs/en/hooks
//! Supported hook events:
//! - SessionStart, SessionEnd, UserPromptSubmit, PreToolUse, PostToolUse,
//!   PostToolUseFailure, Stop, StopFailure
//!
//! Contract:
//! - Config: ~/.claude/settings.json (`hooks.<Event>`)
//! - Stdin: JSON payload
//! - Stdout: Empty (0 bytes) so Tracepoint never injects context into Claude.
//! - Exit code: Always 0 (fail-open).

use anyhow::{Context, Result};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::database::models::{CanonicalToolCategory, EventOutcome, NormalizedEventType};
use crate::ingestion::deduplication::compute_exact_dedup_key;
use crate::ingestion::envelope::{EventEnvelope, CANONICAL_ENVELOPE_VERSION};
use crate::privacy::{
    classify_error_transient, classify_prompt_transient, hash_project_id, hash_session_id,
    sanitize_closed_token, sanitize_metadata_map,
};
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::common::{
    binary_in_path, extract_canonical_tool_signals, extract_transient_error_text,
    inspect_matcher_hooks_json, install_matcher_hooks_json, uninstall_matcher_hooks_json,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "claude-code";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "Stop",
    "StopFailure",
];

const MATCHER_EVENTS: &[&str] = &[
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "StopFailure",
];

pub struct ClaudeCodeAdapter;

#[derive(Debug, Deserialize)]
struct ClaudeHookPayload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    permission_mode: Option<String>,
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Option<Value>,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    error_details: Option<Value>,
    #[serde(default)]
    is_interrupt: Option<bool>,
    #[serde(default)]
    stop_hook_active: Option<bool>,
}

pub fn parse_hook_payload(
    raw_json: &str,
    event_hint: Option<&str>,
    salt: &str,
) -> Result<EventEnvelope> {
    let payload: ClaudeHookPayload =
        serde_json::from_str(raw_json).context("Invalid JSON payload for Claude Code hook")?;

    let hook_event_name = payload
        .hook_event_name
        .as_deref()
        .or(event_hint)
        .unwrap_or("Unknown");

    let timestamp = Utc::now().to_rfc3339();
    let session_id = hash_session_id(PROVIDER_ID, payload.session_id.as_deref(), salt);
    let project_id = hash_project_id(payload.cwd.as_deref(), salt);

    let mut session_meta = Map::new();
    let mut event_meta = Map::new();
    event_meta.insert(
        "provider_event".to_string(),
        Value::String(hook_event_name.to_string()),
    );
    event_meta.insert(
        "basis".to_string(),
        Value::String("directly_observed".to_string()),
    );

    if let Some(perm) = sanitize_closed_token(
        payload.permission_mode.as_deref(),
        &[
            "default",
            "plan",
            "accept_edits",
            "acceptedits",
            "auto",
            "dont_ask",
            "dontask",
            "bypass_permissions",
            "bypasspermissions",
        ],
    ) {
        event_meta.insert("permission_mode".to_string(), Value::String(perm));
    }

    let mut tool_category: Option<CanonicalToolCategory> = None;
    let mut provider_event_id: Option<String> = None;
    let outcome: EventOutcome;
    let mut session_ended = false;
    let mut session_end_reason: Option<String> = None;
    let mut discriminator = hook_event_name.to_string();

    let event_type = match hook_event_name {
        "SessionStart" => {
            if let Some(src) = sanitize_closed_token(
                payload.source.as_deref(),
                &["startup", "resume", "clear", "compact", "other"],
            ) {
                session_meta.insert("source".to_string(), Value::String(src.clone()));
                event_meta.insert("source".to_string(), Value::String(src));
            }
            outcome = EventOutcome::Success;
            NormalizedEventType::SessionStart
        }
        "SessionEnd" => {
            session_ended = true;
            let reason = sanitize_closed_token(
                payload.reason.as_deref(),
                &[
                    "clear",
                    "logout",
                    "prompt_input_exit",
                    "bypass_permissions_disabled",
                    "exit",
                    "other",
                ],
            );
            if let Some(ref r) = reason {
                event_meta.insert("reason".to_string(), Value::String(r.clone()));
            }
            session_end_reason = reason;
            outcome = EventOutcome::Success;
            NormalizedEventType::SessionEnd
        }
        "UserPromptSubmit" => {
            if let Some(prompt_text) = payload.prompt.as_deref() {
                let signals = classify_prompt_transient(prompt_text, salt);
                event_meta.insert(
                    "task_category".to_string(),
                    Value::String(signals.task_category.to_string()),
                );
                event_meta.insert(
                    "correction_signal".to_string(),
                    Value::String(signals.correction_signal.to_string()),
                );
                event_meta.insert(
                    "intent_fingerprint".to_string(),
                    Value::String(signals.intent_fingerprint.clone()),
                );
                event_meta.insert(
                    "length_bucket".to_string(),
                    Value::String(signals.length_bucket.to_string()),
                );
                discriminator.push(':');
                discriminator.push_str(&signals.intent_fingerprint);
            }
            outcome = EventOutcome::Success;
            NormalizedEventType::PromptSubmitted
        }
        "PreToolUse" => {
            let (cat, pevt) = extract_canonical_tool_signals(
                payload.tool_name.as_deref(),
                payload.tool_input.as_ref(),
                payload.tool_use_id.as_deref(),
                false,
                salt,
                &mut event_meta,
                &mut discriminator,
            );
            tool_category = Some(cat);
            provider_event_id = pevt;
            outcome = EventOutcome::Unknown;
            NormalizedEventType::ToolStarted
        }
        "PostToolUse" => {
            let (cat, pevt) = extract_canonical_tool_signals(
                payload.tool_name.as_deref(),
                payload.tool_input.as_ref(),
                payload.tool_use_id.as_deref(),
                false,
                salt,
                &mut event_meta,
                &mut discriminator,
            );
            tool_category = Some(cat);
            provider_event_id = pevt;
            outcome = EventOutcome::Success;
            NormalizedEventType::ToolSucceeded
        }
        "PostToolUseFailure" => {
            let (cat, pevt) = extract_canonical_tool_signals(
                payload.tool_name.as_deref(),
                payload.tool_input.as_ref(),
                payload.tool_use_id.as_deref(),
                false,
                salt,
                &mut event_meta,
                &mut discriminator,
            );
            tool_category = Some(cat);
            provider_event_id = pevt;
            let is_interrupt = payload.is_interrupt.unwrap_or(false);
            let err_str = extract_transient_error_text(payload.error.as_ref(), None);
            let err_class = classify_error_transient(err_str.as_deref(), is_interrupt);
            event_meta.insert(
                "error_class".to_string(),
                Value::String(err_class.to_string()),
            );
            event_meta.insert("is_interrupt".to_string(), Value::Bool(is_interrupt));
            outcome = if is_interrupt {
                EventOutcome::Interrupted
            } else {
                EventOutcome::Failure
            };
            NormalizedEventType::ToolFailed
        }
        "Stop" => {
            if let Some(active) = payload.stop_hook_active {
                event_meta.insert("stop_hook_active".to_string(), Value::Bool(active));
            }
            outcome = EventOutcome::Success;
            NormalizedEventType::TurnCompleted
        }
        "StopFailure" => {
            let err_str = extract_transient_error_text(
                payload.error.as_ref(),
                payload.error_details.as_ref(),
            );
            let err_class = classify_error_transient(err_str.as_deref(), false);
            event_meta.insert(
                "error_class".to_string(),
                Value::String(err_class.to_string()),
            );
            outcome = EventOutcome::Failure;
            NormalizedEventType::TurnFailed
        }
        other => anyhow::bail!("Unsupported Claude Code hook event: {}", other),
    };

    let mut env = EventEnvelope {
        schema_version: CANONICAL_ENVELOPE_VERSION,
        provider_id: PROVIDER_ID.to_string(),
        provider_surface: "cli".to_string(),
        runtime_provider: PROVIDER_ID.to_string(),
        host_application: None,
        execution_surface: "local_cli".to_string(),
        provider_version: None,
        provider_session_id: session_id,
        provider_turn_id: None,
        provider_event_id,
        event_type: hook_event_name.to_string(),
        normalized_event_type: event_type,
        timestamp,
        project_id,
        tool_category,
        outcome,
        duration_ms: None,
        session_ended,
        session_end_reason,
        session_metadata: sanitize_metadata_map(session_meta),
        metadata: sanitize_metadata_map(event_meta),
        dedup_key: None,
        discriminator,
    };
    env.dedup_key = compute_exact_dedup_key(&env);
    Ok(env)
}

impl ProviderAdapter for ClaudeCodeAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["claude", "claude_code"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Claude Code",
            group: "A",
            surfaces: &["cli", "subagents"],
            integration_method: "Native hooks (~/.claude/settings.json)",
            status: SupportStatus::NativeStable,
            stdout_contract: StdoutContract::Empty,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::DirectlyObserved,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://code.claude.com/docs/en/hooks",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.claude/settings.json (hooks object)",
            manual_test_status: "Synthetic verified; live binary not manually verified in CI",
            limitations: "Does not expose internal reasoning tokens or edits made outside Claude Code.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("claude");
        let cfg = self.default_config_path().ok();
        let cfg_dir_exists = cfg
            .as_ref()
            .and_then(|p| p.parent())
            .is_some_and(Path::exists);
        let detected = bin.is_some() || cfg_dir_exists;
        let evidence = match (bin, cfg_dir_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.claude configuration directory".to_string(),
            (None, false) => "Not detected (no `claude` binary or ~/.claude directory)".to_string(),
        };
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected,
            detected_version: None,
            detected_surface: if detected { Some("cli".to_string()) } else { None },
            evidence,
            config_path: cfg,
        }
    }

    fn default_config_path(&self) -> Result<PathBuf> {
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        Ok(home.join(".claude").join("settings.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        inspect_matcher_hooks_json(PROVIDER_ID, "Claude Code", config_path, SUPPORTED_EVENTS)
    }

    fn plan_install(&self, config_path: &Path, _binary_path: &Path) -> Result<InstallPlan> {
        let status = self.inspect_status(config_path);
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Claude Code".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add Tracepoint command hooks to {} (preserving all unrelated settings)",
                config_path.display()
            ),
            events_to_configure: status.missing_events,
            warnings: status.warnings,
        })
    }

    fn install(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        binary_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        install_matcher_hooks_json(
            paths,
            PROVIDER_ID,
            "Claude Code",
            config_path,
            binary_path,
            SUPPORTED_EVENTS,
            MATCHER_EVENTS,
            dry_run,
            Vec::new(),
        )
    }

    fn uninstall(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        uninstall_matcher_hooks_json(paths, PROVIDER_ID, "Claude Code", config_path, dry_run)
    }

    fn parse_event(
        &self,
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        parse_hook_payload(raw_json, event_hint, salt)
    }

    fn synthetic_test_fixture(&self) -> (&'static str, &'static str) {
        (
            "PostToolUseFailure",
            r#"{"session_id":"test-claude","cwd":"/tmp/tracepoint-test","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_use_id":"toolu_test_1","tool_input":{"command":"cargo test"},"error":"test failed: assertion failed","is_interrupt":false}"#,
        )
    }
}
