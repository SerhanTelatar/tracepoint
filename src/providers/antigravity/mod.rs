//! Google Antigravity native hook adapter.
//!
//! Verified against live Antigravity Hooks Guide (`hooks.json`, camelCase protojson):
//! - Supported lifecycle events installed:
//!   `SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `Stop`
//! - `PreInvocation` receives `lastUserInput` and `invocationNum`; Tracepoint
//!   extracts transient prompt signals ONLY when `invocationNum == 0` (start of
//!   each user turn) so multi-tool turns never duplicate the same prompt.
//! - Strict protojson stdout contract:
//!   - `PreToolUse`: `{"decision":"allow"}\n`
//!   - `SessionStart`, `PreInvocation`, `PostToolUse`, `Stop`: `{}\n`
//! - Strictly separate from Gemini CLI (`~/.gemini/settings.json`).

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::database::models::{CanonicalToolCategory, EventOutcome, NormalizedEventType};
use crate::ingestion::deduplication::compute_exact_dedup_key;
use crate::ingestion::envelope::{EventEnvelope, CANONICAL_ENVELOPE_VERSION};
use crate::privacy::{
    classify_error_transient, hash_project_id, hash_session_id, hash_turn_id, sanitize_metadata_map,
};
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::common::{
    attach_prompt_signals, binary_in_path, create_config_backup, extract_binary_from_command,
    extract_canonical_tool_signals, extract_transient_error_text, format_ingest_command,
    is_managed_command, normalize_rfc3339_or_now, read_json_object_safe, write_json_atomically,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "antigravity";
const GROUP_KEY: &str = "tracepoint";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "SessionStart",
    "PreInvocation",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];

const MATCHER_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];

pub struct AntigravityAdapter;

/// Tolerant Antigravity camelCase protojson payload parser.
/// `transcriptPath` and `artifactDirectoryPath` are intentionally omitted so
/// transcripts are never deserialized or read.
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
    #[serde(default, alias = "lastUserInput")]
    last_user_input: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default, alias = "invocationNum")]
    invocation_num: Option<u64>,
    #[serde(default, alias = "initialNumSteps")]
    initial_num_steps: Option<u64>,
    #[serde(default, alias = "stepIdx")]
    step_idx: Option<u64>,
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
    #[serde(default, alias = "terminationReason")]
    termination_reason: Option<String>,
    #[serde(default, alias = "continuationActive")]
    continuation_active: Option<bool>,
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

/// Returns the exact strict-protojson stdout bytes for a given Antigravity event.
pub fn stdout_bytes_for_event(event_hint: Option<&str>) -> &'static [u8] {
    match event_hint {
        Some("PreToolUse") => b"{\"decision\":\"allow\"}\n",
        _ => b"{}\n",
    }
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
            .or_else(|| {
                payload
                    .workspace_paths
                    .as_ref()
                    .and_then(|v| v.first())
                    .map(String::as_str)
            });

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
        let mut provider_turn_id: Option<String> = None;
        let outcome: EventOutcome;
        let mut discriminator = hook_event_name.to_string();

        let event_type = match hook_event_name {
            "SessionStart" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "PreInvocation" => {
                // Antigravity fires PreInvocation before EVERY model call in a turn
                // (invocationNum = 0 at user message start, 1..N after tool calls).
                // Record user prompt signals ONLY on invocationNum == 0 to avoid duplicates.
                let inv_num = payload.invocation_num.unwrap_or(0);
                if inv_num > 0 {
                    bail!("skip_subsequent_pre_invocation: invocationNum={}", inv_num);
                }
                if let Some(steps) = payload.initial_num_steps {
                    let turn_raw = format!("{}:turn:{}", raw_conv.unwrap_or("agy"), steps);
                    provider_turn_id = Some(hash_turn_id(&turn_raw, salt));
                    provider_event_id = Some(crate::privacy::hash_provider_event_id(&turn_raw, salt));
                }
                let prompt_opt = payload
                    .last_user_input
                    .as_deref()
                    .or(payload.prompt.as_deref())
                    .filter(|s| !s.trim().is_empty());
                if let Some(prompt_text) = prompt_opt {
                    attach_prompt_signals(prompt_text, salt, &mut event_meta, &mut discriminator);
                }
                outcome = EventOutcome::Success;
                NormalizedEventType::PromptSubmitted
            }
            "UserPromptSubmit" => {
                let prompt_opt = payload
                    .prompt
                    .as_deref()
                    .or(payload.last_user_input.as_deref())
                    .filter(|s| !s.trim().is_empty());
                if let Some(prompt_text) = prompt_opt {
                    attach_prompt_signals(prompt_text, salt, &mut event_meta, &mut discriminator);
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
                provider_event_id = pevt.or_else(|| {
                    payload.step_idx.map(|idx| {
                        crate::privacy::hash_provider_event_id(
                            &format!("{}:pre:{}", raw_conv.unwrap_or("agy"), idx),
                            salt,
                        )
                    })
                });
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
                provider_event_id = pevt.or_else(|| {
                    payload.step_idx.map(|idx| {
                        crate::privacy::hash_provider_event_id(
                            &format!("{}:post:{}", raw_conv.unwrap_or("agy"), idx),
                            salt,
                        )
                    })
                });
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
            "Stop" => {
                if let Some(active) = payload.continuation_active {
                    event_meta.insert("stop_hook_active".to_string(), Value::Bool(active));
                }
                let reason = payload.termination_reason.as_deref().unwrap_or("");
                let err_str = extract_transient_error_text(payload.error.as_ref(), None);
                if reason == "ERROR" || err_str.is_some() {
                    let err_class = classify_error_transient(err_str.as_deref(), false);
                    event_meta.insert(
                        "error_class".to_string(),
                        Value::String(err_class.to_string()),
                    );
                    outcome = EventOutcome::Failure;
                    NormalizedEventType::TurnFailed
                } else if reason == "USER_CANCELED" {
                    outcome = EventOutcome::Interrupted;
                    NormalizedEventType::TurnCompleted
                } else {
                    outcome = EventOutcome::Success;
                    NormalizedEventType::TurnCompleted
                }
            }
            "AgentResponse" | "PostInvocation" => {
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
            provider_turn_id,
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
            status: SupportStatus::NativeStable,
            stdout_contract: StdoutContract::EmptyJsonObject,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::DirectlyObserved,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://antigravity.google/docs/hooks/",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.gemini/config/hooks.json (named hook group `tracepoint`)",
            manual_test_status: "Live verified on macOS Antigravity 2.0 (SessionStart, PreInvocation, PreToolUse, PostToolUse, Stop)",
            limitations: "Separate from Gemini CLI (~/.gemini/settings.json). PreInvocation gated to invocationNum==0 to avoid duplicate prompt counts on multi-tool turns.",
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
            for k in group_val.keys() {
                if k != "enabled" {
                    removed.push(k.clone());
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
            r#"{"conversationId":"agy-conv-1","workspacePaths":["/tmp/tracepoint-test"],"hookEventName":"PostToolUse","toolCall":{"id":"tc-1","name":"run_command","args":{"CommandLine":"cargo test"}},"error":"exit status 1: test failed"}"#,
        )
    }
}
