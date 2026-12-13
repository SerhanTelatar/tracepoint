//! Google Antigravity native hook adapter.
//!
//! Verified against https://antigravity.google/docs/hooks/
//! Strictly separate from Gemini CLI (`gemini-cli`) even though both store
//! user configuration under `~/.gemini/`:
//! - Antigravity uses `~/.gemini/config/hooks.json` with named hook groups
//!   (`"tracepoint": { "enabled": true, "PreToolUse": [...], ... }`).
//! - Gemini CLI uses `~/.gemini/settings.json` (`hooks.<Event>`).
//! - Antigravity payloads use `conversationId`, `workspacePaths`, `tool_call`/`toolCall`.
//! - Antigravity stdout MUST be valid JSON (`{"decision":"allow"}\n`); plain text
//!   on stdout is surfaced to the user as an interactive system message!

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
    sanitize_metadata_map,
};
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::common::{
    binary_in_path, create_config_backup, extract_binary_from_command,
    extract_canonical_tool_signals, extract_transient_error_text, format_ingest_command,
    is_managed_command, normalize_rfc3339_or_now, read_json_object_safe, write_json_atomically,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "antigravity";
const GROUP_KEY: &str = "tracepoint";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "AgentResponse",
    "Stop",
];

const MATCHER_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];

pub struct AntigravityAdapter;

/// Tolerant Antigravity hook payload parser.
/// `transcriptPath` and raw response text are intentionally ignored.
#[derive(Debug, Deserialize)]
struct AntigravityPayload {
    #[serde(default, alias = "conversation_id", alias = "session_id")]
    conversation_id: Option<String>,
    #[serde(default, alias = "conversationId")]
    conversation_id_camel: Option<String>,
    #[serde(default, alias = "workspacePaths")]
    workspace_paths: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default, alias = "hookEventName", alias = "event")]
    hook_event_name: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default, alias = "toolCall")]
    tool_call: Option<AntigravityToolCall>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Option<Value>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default, alias = "toolResult")]
    tool_result: Option<Value>,
    #[serde(default)]
    duration_ms: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct AntigravityToolCall {
    #[serde(default, alias = "toolName")]
    name: Option<String>,
    #[serde(default, alias = "arguments", alias = "input")]
    args: Option<Value>,
    #[serde(default, alias = "callId")]
    id: Option<String>,
}

impl AntigravityAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: AntigravityPayload =
            serde_json::from_str(raw_json).context("Invalid JSON payload for Antigravity hook")?;

        let hook_event_name = payload
            .hook_event_name
            .as_deref()
            .or(event_hint)
            .unwrap_or("Unknown");

        let raw_conv = payload
            .conversation_id_camel
            .as_deref()
            .or(payload.conversation_id.as_deref());
        let raw_cwd = payload
            .cwd
            .as_deref()
            .or_else(|| payload.workspace_paths.as_ref().and_then(|v| v.first()).map(String::as_str));

        let timestamp = normalize_rfc3339_or_now(payload.timestamp.as_deref());
        let session_id = hash_session_id(PROVIDER_ID, raw_conv, salt);
        let project_id = hash_project_id(raw_cwd, salt);

        let mut event_meta = Map::new();
        event_meta.insert(
            "provider_event".to_string(),
            Value::String(hook_event_name.to_string()),
        );
        event_meta.insert(
            "basis".to_string(),
            Value::String("directly_observed".to_string()),
        );

        let tool_name = payload
            .tool_call
            .as_ref()
            .and_then(|tc| tc.name.as_deref())
            .or(payload.tool_name.as_deref());
        let tool_args = payload
            .tool_call
            .as_ref()
            .and_then(|tc| tc.args.as_ref())
            .or(payload.tool_input.as_ref());
        let tool_id = payload
            .tool_call
            .as_ref()
            .and_then(|tc| tc.id.as_deref());

        let mut tool_category: Option<CanonicalToolCategory> = None;
        let mut provider_event_id: Option<String> = None;
        let outcome: EventOutcome;
        let mut discriminator = hook_event_name.to_string();

        let event_type = match hook_event_name {
            "SessionStart" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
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
                    tool_name,
                    tool_args,
                    tool_id,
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
                    tool_name,
                    tool_args,
                    tool_id,
                    false,
                    salt,
                    &mut event_meta,
                    &mut discriminator,
                );
                tool_category = Some(cat);
                provider_event_id = pevt;
                let res_err = payload
                    .tool_result
                    .as_ref()
                    .and_then(|r| r.get("error"));
                let err_str = extract_transient_error_text(payload.error.as_ref(), res_err);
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
            "AgentResponse" | "Stop" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::TurnCompleted
            }
            other => anyhow::bail!("Unsupported Antigravity hook event: {}", other),
        };

        let mut env = EventEnvelope {
            schema_version: CANONICAL_ENVELOPE_VERSION,
            provider_id: PROVIDER_ID.to_string(),
            provider_surface: "ide_cli".to_string(),
            runtime_provider: PROVIDER_ID.to_string(),
            host_application: None,
            execution_surface: "ide_agent".to_string(),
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
            duration_ms: payload.duration_ms,
            session_ended: false,
            session_end_reason: None,
            session_metadata: Map::new(),
            metadata: sanitize_metadata_map(event_meta),
            dedup_key: None,
            discriminator,
        };
        env.dedup_key = compute_exact_dedup_key(&env);
        Ok(env)
    }
}

impl ProviderAdapter for AntigravityAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["google-antigravity", "agy"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Google Antigravity",
            group: "A",
            surfaces: &["ide", "cli", "acp"],
            integration_method: "Native hooks (~/.gemini/config/hooks.json)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::AllowJsonObject,
            session_events: EventSupport::Inferred,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://antigravity.google/docs/hooks/",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.gemini/config/hooks.json (named hook group `tracepoint`)",
            manual_test_status: "Synthetic verified; live Antigravity runtime not manually verified in CI",
            limitations: "Separate from Gemini CLI (~/.gemini/settings.json). Cross-surface deduplication guards against double-counting if both run simultaneously.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("agy").or_else(|| binary_in_path("antigravity"));
        let agy_dir = dirs::home_dir().map(|h| h.join(".gemini").join("antigravity"));
        let agy_exists = agy_dir.as_ref().is_some_and(|p| p.exists());
        let cfg = self.default_config_path().ok();
        let detected = bin.is_some() || agy_exists;
        let evidence = match (bin, agy_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.gemini/antigravity directory".to_string(),
            (None, false) => "Not detected (no `agy`/`antigravity` binary or ~/.gemini/antigravity)".to_string(),
        };
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected,
            detected_version: None,
            detected_surface: if detected {
                Some("ide_cli".to_string())
            } else {
                None
            },
            evidence,
            config_path: cfg,
        }
    }

    fn default_config_path(&self) -> Result<PathBuf> {
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        Ok(home.join(".gemini").join("config").join("hooks.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        if !config_path.exists() {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Google Antigravity".to_string(),
                config_path: config_path.to_path_buf(),
                config_exists: false,
                valid_config: true,
                installed_events: Vec::new(),
                missing_events: SUPPORTED_EVENTS.iter().map(|s| s.to_string()).collect(),
                referenced_binaries: Vec::new(),
                warnings: Vec::new(),
            };
        }

        let Ok((root, _)) = read_json_object_safe(config_path) else {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Google Antigravity".to_string(),
                config_path: config_path.to_path_buf(),
                config_exists: true,
                valid_config: false,
                installed_events: Vec::new(),
                missing_events: SUPPORTED_EVENTS.iter().map(|s| s.to_string()).collect(),
                referenced_binaries: Vec::new(),
                warnings: vec![format!("Malformed JSON in {}", config_path.display())],
            };
        };

        let mut installed = Vec::new();
        let mut missing = Vec::new();
        let mut bins = Vec::new();
        let group = root.get(GROUP_KEY).and_then(Value::as_object);

        for &ev in SUPPORTED_EVENTS {
            let mut found = false;
            if let Some(arr) = group.and_then(|g| g.get(ev)).and_then(Value::as_array) {
                if MATCHER_EVENTS.contains(&ev) {
                    for entry in arr {
                        if let Some(hooks) = entry.get("hooks").and_then(Value::as_array) {
                            for h in hooks {
                                if let Some(cmd) = h.get("command").and_then(Value::as_str) {
                                    if is_managed_command(cmd) {
                                        found = true;
                                        if let Some(b) = extract_binary_from_command(cmd) {
                                            if !bins.contains(&b) {
                                                bins.push(b);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    for h in arr {
                        if let Some(cmd) = h.get("command").and_then(Value::as_str) {
                            if is_managed_command(cmd) {
                                found = true;
                                if let Some(b) = extract_binary_from_command(cmd) {
                                    if !bins.contains(&b) {
                                        bins.push(b);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if found {
                installed.push(ev.to_string());
            } else {
                missing.push(ev.to_string());
            }
        }

        ProviderInstallStatus {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Google Antigravity".to_string(),
            config_path: config_path.to_path_buf(),
            config_exists: true,
            valid_config: true,
            installed_events: installed,
            missing_events: missing,
            referenced_binaries: bins,
            warnings: Vec::new(),
        }
    }

    fn plan_install(&self, config_path: &Path, _binary_path: &Path) -> Result<InstallPlan> {
        let status = self.inspect_status(config_path);
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Google Antigravity".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add named hook group `\"{}\"` to {} (preserving all other Antigravity hook groups)",
                GROUP_KEY,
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
        if let Some(existing) = root.get(GROUP_KEY) {
            if !existing.is_object() {
                bail!(
                    "Existing `{}` key in {} is not a JSON object; refusing to modify",
                    GROUP_KEY,
                    config_path.display()
                );
            }
        }

        let group_obj = root
            .entry(GROUP_KEY.to_string())
            .or_insert_with(|| json!({ "enabled": true }))
            .as_object_mut()
            .expect("validated group object");
        group_obj
            .entry("enabled".to_string())
            .or_insert(Value::Bool(true));

        let mut added = Vec::new();
        let mut already = Vec::new();

        for &ev in SUPPORTED_EVENTS {
            let cmd = format_ingest_command(binary_path, PROVIDER_ID, ev);
            let arr = group_obj
                .entry(ev.to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .with_context(|| format!("Antigravity hook `{}` is not an array", ev))?;

            let has_managed = if MATCHER_EVENTS.contains(&ev) {
                arr.iter().any(|g| {
                    g.get("hooks")
                        .and_then(Value::as_array)
                        .map(|hs| {
                            hs.iter().any(|h| {
                                h.get("command")
                                    .and_then(Value::as_str)
                                    .is_some_and(is_managed_command)
                            })
                        })
                        .unwrap_or(false)
                })
            } else {
                arr.iter().any(|h| {
                    h.get("command")
                        .and_then(Value::as_str)
                        .is_some_and(is_managed_command)
                })
            };

            if has_managed {
                already.push(ev.to_string());
                continue;
            }

            if MATCHER_EVENTS.contains(&ev) {
                arr.push(json!({
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": cmd,
                            "timeout": 5
                        }
                    ]
                }));
            } else {
                arr.push(json!({
                    "type": "command",
                    "command": cmd,
                    "timeout": 5
                }));
            }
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
            display_name: "Google Antigravity".to_string(),
            config_path: config_path.to_path_buf(),
            dry_run,
            backup_path,
            added_events: added,
            already_installed_events: already,
            removed_events: Vec::new(),
            warnings: Vec::new(),
            modified,
        })
    }

    fn uninstall(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        if !config_path.exists() {
            return Ok(SetupReport {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Google Antigravity".to_string(),
                config_path: config_path.to_path_buf(),
                dry_run,
                backup_path: None,
                added_events: Vec::new(),
                already_installed_events: Vec::new(),
                removed_events: Vec::new(),
                warnings: vec![format!("{} does not exist.", config_path.display())],
                modified: false,
            });
        }

        let (mut root, existed) = read_json_object_safe(config_path)?;
        let mut removed = Vec::new();

        if let Some(group_val) = root.get(GROUP_KEY).and_then(Value::as_object) {
            for &ev in SUPPORTED_EVENTS {
                if group_val.contains_key(ev) {
                    removed.push(ev.to_string());
                }
            }
        }
        let modified = root.remove(GROUP_KEY).is_some();
        let mut backup_path = None;
        if modified && !dry_run {
            if existed {
                backup_path = Some(create_config_backup(paths, PROVIDER_ID, config_path)?);
            }
            write_json_atomically(config_path, &root)?;
        }

        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Google Antigravity".to_string(),
            config_path: config_path.to_path_buf(),
            dry_run,
            backup_path,
            added_events: Vec::new(),
            already_installed_events: Vec::new(),
            removed_events: removed,
            warnings: Vec::new(),
            modified,
        })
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
            r#"{"conversationId":"agy-conv-1","workspacePaths":["/tmp/tracepoint-test"],"hookEventName":"PostToolUse","toolCall":{"id":"tc-1","name":"run_command","args":{"CommandLine":"cargo test"}},"toolResult":{"error":"test failed: assertion failed"}}"#,
        )
    }
}
