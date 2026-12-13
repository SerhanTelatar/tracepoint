//! Gemini CLI native hook adapter.
//!
//! Verified against https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/reference.md
//! Strictly separate from Google Antigravity (`antigravity`).
//!
//! Supported hook events:
//! - SessionStart, SessionEnd, BeforeAgent, AfterAgent, BeforeTool, AfterTool
//!
//! Contract:
//! - Config: ~/.gemini/settings.json (`hooks.<Event>`)
//! - Stdin: JSON payload with base fields (`session_id`, `cwd`, `hook_event_name`, `timestamp`)
//! - Stdout: Strictly valid JSON object (`{}\n`)

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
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
    binary_in_path, create_config_backup, extract_canonical_tool_signals,
    extract_transient_error_text, format_ingest_command, inspect_matcher_hooks_json,
    is_managed_command, normalize_rfc3339_or_now, read_json_object_safe,
    uninstall_matcher_hooks_json, write_json_atomically,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "gemini-cli";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "BeforeAgent",
    "AfterAgent",
    "BeforeTool",
    "AfterTool",
];

pub struct GeminiCliAdapter;

#[derive(Debug, Deserialize)]
struct GeminiHookPayload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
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
    stop_hook_active: Option<bool>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Option<Value>,
    #[serde(default)]
    tool_response: Option<GeminiToolResponse>,
    #[serde(default)]
    mcp_context: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct GeminiToolResponse {
    #[serde(default)]
    error: Option<Value>,
}

fn gemini_hook_name(event_name: &str) -> String {
    let mut kebab = String::new();
    for (idx, ch) in event_name.chars().enumerate() {
        if ch.is_ascii_uppercase() && idx > 0 {
            kebab.push('-');
        }
        kebab.push(ch.to_ascii_lowercase());
    }
    format!("tracepoint-{}", kebab)
}

pub fn parse_hook_payload(
    raw_json: &str,
    event_hint: Option<&str>,
    salt: &str,
) -> Result<EventEnvelope> {
    let payload: GeminiHookPayload =
        serde_json::from_str(raw_json).context("Invalid JSON payload for Gemini CLI hook")?;

    let hook_event_name = payload
        .hook_event_name
        .as_deref()
        .or(event_hint)
        .unwrap_or("Unknown");

    let timestamp = normalize_rfc3339_or_now(payload.timestamp.as_deref());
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

    let mut tool_category: Option<CanonicalToolCategory> = None;
    let outcome: EventOutcome;
    let mut session_ended = false;
    let mut session_end_reason: Option<String> = None;
    let mut discriminator = hook_event_name.to_string();

    let event_type = match hook_event_name {
        "SessionStart" => {
            if let Some(src) = sanitize_closed_token(
                payload.source.as_deref(),
                &["startup", "resume", "clear", "other"],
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
                &["exit", "clear", "logout", "prompt_input_exit", "other"],
            );
            if let Some(ref r) = reason {
                event_meta.insert("reason".to_string(), Value::String(r.clone()));
            }
            session_end_reason = reason;
            outcome = EventOutcome::Success;
            NormalizedEventType::SessionEnd
        }
        "BeforeAgent" => {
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
        "AfterAgent" => {
            if let Some(active) = payload.stop_hook_active {
                event_meta.insert("stop_hook_active".to_string(), Value::Bool(active));
            }
            outcome = EventOutcome::Success;
            NormalizedEventType::TurnCompleted
        }
        "BeforeTool" => {
            let (cat, _) = extract_canonical_tool_signals(
                payload.tool_name.as_deref(),
                payload.tool_input.as_ref(),
                None,
                payload.mcp_context.is_some(),
                salt,
                &mut event_meta,
                &mut discriminator,
            );
            tool_category = Some(cat);
            outcome = EventOutcome::Unknown;
            NormalizedEventType::ToolStarted
        }
        "AfterTool" => {
            let (cat, _) = extract_canonical_tool_signals(
                payload.tool_name.as_deref(),
                payload.tool_input.as_ref(),
                None,
                payload.mcp_context.is_some(),
                salt,
                &mut event_meta,
                &mut discriminator,
            );
            tool_category = Some(cat);
            let err_str = extract_transient_error_text(
                payload.tool_response.as_ref().and_then(|tr| tr.error.as_ref()),
                None,
            );
            if let Some(err) = err_str {
                let err_class = classify_error_transient(Some(&err), false);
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
        other => anyhow::bail!("Unsupported Gemini CLI hook event: {}", other),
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
        provider_event_id: None,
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

impl ProviderAdapter for GeminiCliAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["gemini", "gemini_cli"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Gemini CLI",
            group: "A",
            surfaces: &["cli"],
            integration_method: "Native hooks (~/.gemini/settings.json)",
            status: SupportStatus::NativeStable,
            stdout_contract: StdoutContract::EmptyJsonObject,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/reference.md",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.gemini/settings.json (hooks object; preserves hooksConfig)",
            manual_test_status: "Synthetic verified; live binary not manually verified in CI",
            limitations: "Tool failures inferred from AfterTool tool_response.error; no dedicated API StopFailure hook.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("gemini");
        let cfg = self.default_config_path().ok();
        let settings_exists = cfg.as_ref().is_some_and(|p| p.exists());
        let detected = bin.is_some() || settings_exists;
        let evidence = match (bin, settings_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.gemini/settings.json".to_string(),
            (None, false) => "Not detected (no `gemini` binary or ~/.gemini/settings.json)".to_string(),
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
        Ok(home.join(".gemini").join("settings.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        let mut status =
            inspect_matcher_hooks_json(PROVIDER_ID, "Gemini CLI", config_path, SUPPORTED_EVENTS);
        if status.config_exists && status.valid_config {
            if let Ok((root, _)) = read_json_object_safe(config_path) {
                if let Some(false) = root
                    .get("hooksConfig")
                    .and_then(Value::as_object)
                    .and_then(|hc| hc.get("enabled"))
                    .and_then(Value::as_bool)
                {
                    status
                        .warnings
                        .push("Gemini CLI has hooksConfig.enabled = false.".to_string());
                }
            }
        }
        status
    }

    fn plan_install(&self, config_path: &Path, _binary_path: &Path) -> Result<InstallPlan> {
        let status = self.inspect_status(config_path);
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Gemini CLI".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add Tracepoint named hooks to {} (preserving hooksConfig and unrelated settings)",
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
        let (mut root, existed) = read_json_object_safe(config_path)?;
        let mut warnings = Vec::new();
        if let Some(false) = root
            .get("hooksConfig")
            .and_then(Value::as_object)
            .and_then(|hc| hc.get("enabled"))
            .and_then(Value::as_bool)
        {
            warnings.push(
                "Gemini CLI settings currently have hooksConfig.enabled = false; Tracepoint preserved this setting, so hooks will remain inactive until you enable hooksConfig.enabled.".to_string(),
            );
        }

        if let Some(existing_hooks) = root.get("hooks") {
            if !existing_hooks.is_object() {
                bail!(
                    "Existing \"hooks\" field in {} is not a JSON object; refusing to modify it",
                    config_path.display()
                );
            }
        }

        let hooks_obj = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("validated hooks object");

        let mut added = Vec::new();
        let mut already = Vec::new();

        for &ev in SUPPORTED_EVENTS {
            let entries = hooks_obj
                .entry(ev.to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .with_context(|| format!("Gemini hooks entry `{}` is not an array", ev))?;

            let has_managed = entries.iter().any(|g| {
                g.get("hooks")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter().any(|h| {
                            h.get("command")
                                .and_then(Value::as_str)
                                .is_some_and(is_managed_command)
                                || h.get("name")
                                    .and_then(Value::as_str)
                                    .is_some_and(|n| n.starts_with("tracepoint-"))
                        })
                    })
                    .unwrap_or(false)
            });

            if has_managed {
                already.push(ev.to_string());
                continue;
            }

            let cmd = format_ingest_command(binary_path, PROVIDER_ID, ev);
            entries.push(json!({
                "matcher": "*",
                "hooks": [
                    {
                        "name": gemini_hook_name(ev),
                        "type": "command",
                        "command": cmd,
                        "timeout": 3000
                    }
                ]
            }));
            added.push(ev.to_string());
        }

        let modified = !added.is_empty();
        let mut backup_path = None;
        if modified && !dry_run {
            if existed {
                backup_path = Some(create_config_backup(paths, PROVIDER_ID, config_path)?);
            }
            write_json_atomically(config_path, &root)?;
        }

        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Gemini CLI".to_string(),
            config_path: config_path.to_path_buf(),
            dry_run,
            backup_path,
            added_events: added,
            already_installed_events: already,
            removed_events: Vec::new(),
            warnings,
            modified,
        })
    }

    fn uninstall(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        uninstall_matcher_hooks_json(paths, PROVIDER_ID, "Gemini CLI", config_path, dry_run)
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
            "AfterTool",
            r#"{"session_id":"gemini-test-1","cwd":"/tmp/tracepoint-test","hook_event_name":"AfterTool","timestamp":"2026-12-13T10:00:00Z","tool_name":"run_shell_command","tool_input":{"command":"cargo test"},"tool_response":{"error":{"message":"test failed"}}}"#,
        )
    }
}
