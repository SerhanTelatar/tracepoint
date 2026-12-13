//! OpenAI Codex CLI native hook adapter.
//!
//! Verified against https://developers.openai.com/codex/hooks
//! Scope: Local Codex CLI & local agent sessions ONLY (distinct from ChatGPT app
//! and Codex cloud-hosted sessions).
//!
//! Supported lifecycle events:
//! - SessionStart, SessionEnd, UserPromptSubmit, PreToolUse, PostToolUse, Stop
//!
//! Contract:
//! - Config: `$CODEX_HOME/hooks.json` (defaults to `~/.codex/hooks.json`)
//! - Stdin: JSON payload
//! - Stdout: Empty (0 bytes) with exit code 0 (never exit 2 / block)
//! - Trust model: Codex tracks hook configuration hashes (`trusted_hash`) and
//!   requires explicit user trust via `/hooks` or Codex settings after install.

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::database::models::{CanonicalToolCategory, EventOutcome, NormalizedEventType};
use crate::ingestion::deduplication::compute_exact_dedup_key;
use crate::ingestion::envelope::{EventEnvelope, CANONICAL_ENVELOPE_VERSION};
use crate::privacy::{
    classify_error_transient, classify_prompt_transient, hash_project_id, hash_session_id,
    hash_turn_id, sanitize_closed_token, sanitize_metadata_map,
};
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::common::{
    binary_in_path, extract_canonical_tool_signals, extract_transient_error_text,
    inspect_matcher_hooks_json, install_matcher_hooks_json, normalize_rfc3339_or_now,
    uninstall_matcher_hooks_json,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "codex";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];

const MATCHER_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];

pub struct CodexAdapter;

#[derive(Debug, Deserialize)]
struct CodexHookPayload {
    #[serde(default, alias = "thread_id")]
    session_id: Option<String>,
    #[serde(default)]
    turn_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default, alias = "event")]
    hook_event_name: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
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
    #[serde(default, alias = "call_id")]
    tool_use_id: Option<String>,
    #[serde(default)]
    tool_response: Option<Value>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    exit_code: Option<i64>,
    #[serde(default)]
    duration_ms: Option<u64>,
    #[serde(default)]
    stop_hook_active: Option<bool>,
}

impl CodexAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: CodexHookPayload =
            serde_json::from_str(raw_json).context("Invalid JSON payload for Codex CLI hook")?;

        let hook_event_name = payload
            .hook_event_name
            .as_deref()
            .or(event_hint)
            .unwrap_or("Unknown");

        let timestamp = normalize_rfc3339_or_now(payload.timestamp.as_deref());
        let session_id = hash_session_id(PROVIDER_ID, payload.session_id.as_deref(), salt);
        let turn_id = payload
            .turn_id
            .as_deref()
            .map(|t| hash_turn_id(t, salt));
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
                    &["startup", "resume", "subagent", "clear", "other"],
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
                    &["exit", "clear", "logout", "interrupt", "other"],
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

                let response_err = payload
                    .tool_response
                    .as_ref()
                    .and_then(|v| v.get("error"));
                let err_text = extract_transient_error_text(payload.error.as_ref(), response_err);
                let nonzero = payload.exit_code.is_some_and(|c| c != 0);

                if err_text.is_some() || nonzero {
                    let fallback = if nonzero && err_text.is_none() {
                        Some("command exited with non-zero exit code")
                    } else {
                        err_text.as_deref()
                    };
                    let err_class = classify_error_transient(fallback, false);
                    event_meta.insert(
                        "error_class".to_string(),
                        Value::String(err_class.to_string()),
                    );
                    outcome = EventOutcome::Failure;
                    NormalizedEventType::ToolFailed
                } else {
                    outcome = EventOutcome::Success;
                    NormalizedEventType::ToolSucceeded
                }
            }
            "Stop" => {
                if let Some(active) = payload.stop_hook_active {
                    event_meta.insert("stop_hook_active".to_string(), Value::Bool(active));
                }
                outcome = EventOutcome::Success;
                NormalizedEventType::TurnCompleted
            }
            other => anyhow::bail!("Unsupported Codex CLI hook event: {}", other),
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
            provider_turn_id: turn_id,
            provider_event_id,
            event_type: hook_event_name.to_string(),
            normalized_event_type: event_type,
            timestamp,
            project_id,
            tool_category,
            outcome,
            duration_ms: payload.duration_ms,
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
}

impl ProviderAdapter for CodexAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["openai-codex", "codex-cli"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "OpenAI Codex CLI",
            group: "A",
            surfaces: &["cli", "local_subagents"],
            integration_method: "Native hooks ($CODEX_HOME/hooks.json or ~/.codex/hooks.json)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::Empty,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://developers.openai.com/codex/hooks",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "$CODEX_HOME/hooks.json (defaults to ~/.codex/hooks.json)",
            manual_test_status: "Synthetic verified; live binary not manually verified in CI",
            limitations: "Local CLI only (excludes Codex cloud sessions). Requires explicit user trust in Codex (/hooks) after hook changes due to trusted_hash verification.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("codex");
        let cfg = self.default_config_path().ok();
        let cfg_dir_exists = cfg
            .as_ref()
            .and_then(|p| p.parent())
            .is_some_and(Path::exists);
        let detected = bin.is_some() || cfg_dir_exists;
        let evidence = match (bin, cfg_dir_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.codex (or $CODEX_HOME) directory".to_string(),
            (None, false) => "Not detected (no `codex` binary or ~/.codex directory)".to_string(),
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
        if let Some(codex_home) = std::env::var_os("CODEX_HOME") {
            return Ok(PathBuf::from(codex_home).join("hooks.json"));
        }
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        Ok(home.join(".codex").join("hooks.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        inspect_matcher_hooks_json(PROVIDER_ID, "OpenAI Codex CLI", config_path, SUPPORTED_EVENTS)
    }

    fn plan_install(&self, config_path: &Path, _binary_path: &Path) -> Result<InstallPlan> {
        let status = self.inspect_status(config_path);
        let mut warnings = status.warnings;
        warnings.push(
            "Codex CLI verifies hook hashes (`trusted_hash`): after setup, approve the updated hooks inside Codex via `/hooks`."
                .to_string(),
        );
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "OpenAI Codex CLI".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add Tracepoint lifecycle hooks to {} (preserving unrelated Codex hooks)",
                config_path.display()
            ),
            events_to_configure: status.missing_events,
            warnings,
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
            "OpenAI Codex CLI",
            config_path,
            binary_path,
            SUPPORTED_EVENTS,
            MATCHER_EVENTS,
            dry_run,
            vec![
                "Remember to approve Tracepoint hooks in Codex via `/hooks` (Codex skips untrusted hook hashes by default)."
                    .to_string(),
            ],
        )
    }

    fn uninstall(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        uninstall_matcher_hooks_json(paths, PROVIDER_ID, "OpenAI Codex CLI", config_path, dry_run)
    }

    fn parse_event(
        &self,
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        Self::parse_hook_payload(raw_json, event_hint, salt)
    }

    fn synthetic_test_fixture(&self) -> (&'static str, &'static str) {
        (
            "PostToolUse",
            r#"{"session_id":"codex-test-1","turn_id":"turn-1","cwd":"/tmp/tracepoint-test","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"call_1","tool_input":{"command":"cargo test"},"exit_code":1,"error":"test failed: assertion failed"}"#,
        )
    }
}
