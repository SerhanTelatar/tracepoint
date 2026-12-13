//! Windsurf Cascade & Devin Local versioned hook adapter.
//!
//! Verified against:
//! - Windsurf Cascade: https://docs.windsurf.com/windsurf/cascade/hooks
//! - Devin Local / CLI: https://docs.devin.ai/desktop/devin-local/customizations
//!
//! Distinguishes the two configuration models cleanly:
//! 1. Modern Devin Local (`~/.config/devin/config.json` -> `hooks.<PascalCaseEvent>`)
//! 2. Legacy Windsurf Cascade (`~/.codeium/windsurf/hooks.json` -> `hooks.<snake_case_event>`)
//!
//! Never blindly installs legacy Cascade hooks into a Devin Local config or vice versa.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::database::models::{CanonicalToolCategory, EventOutcome, NormalizedEventType};
use crate::ingestion::deduplication::compute_exact_dedup_key;
use crate::ingestion::envelope::{EventEnvelope, CANONICAL_ENVELOPE_VERSION};
use crate::privacy::{
    canonical_category_for_command_family, classify_error_transient,
    classify_file_group_transient, classify_prompt_transient, classify_shell_command_transient,
    hash_project_id, hash_session_id, sanitize_metadata_map,
};
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::common::{
    binary_in_path, create_config_backup, extract_binary_from_command,
    extract_canonical_tool_signals, extract_transient_error_text, format_ingest_command,
    inspect_matcher_hooks_json, install_matcher_hooks_json, is_managed_command,
    normalize_rfc3339_or_now, read_json_object_safe, uninstall_matcher_hooks_json,
    write_json_atomically,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "windsurf";

pub const CASCADE_EVENTS: &[&str] = &[
    "pre_user_prompt",
    "pre_read_code",
    "post_read_code",
    "pre_write_code",
    "post_write_code",
    "pre_run_command",
    "post_run_command",
    "pre_mcp_tool_use",
    "post_mcp_tool_use",
    "post_cascade_response",
];

pub const DEVIN_LOCAL_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];

const DEVIN_MATCHER_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];

pub struct WindsurfDevinAdapter;

#[derive(Debug, Deserialize)]
struct WindsurfDevinPayload {
    #[serde(default, alias = "trajectory_id", alias = "conversation_id")]
    session_id: Option<String>,
    #[serde(default, alias = "agent_action_name", alias = "event")]
    hook_event_name: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    command: Option<String>,
    #[serde(default)]
    file_path: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default, alias = "tool_info")]
    tool_input: Option<Value>,
    #[serde(default)]
    tool_use_id: Option<String>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    exit_code: Option<i64>,
}

fn is_devin_config_path(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    s.contains("devin")
}

impl WindsurfDevinAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: WindsurfDevinPayload = serde_json::from_str(raw_json)
            .context("Invalid JSON payload for Windsurf / Devin Local hook")?;

        let hook_event_name = payload
            .hook_event_name
            .as_deref()
            .or(event_hint)
            .unwrap_or("Unknown");

        let is_devin_event = DEVIN_LOCAL_EVENTS.contains(&hook_event_name);
        let surface = if is_devin_event {
            "devin_local"
        } else {
            "windsurf_cascade"
        };

        let timestamp = normalize_rfc3339_or_now(payload.timestamp.as_deref());
        let session_id = hash_session_id(PROVIDER_ID, payload.session_id.as_deref(), salt);
        let project_id = hash_project_id(payload.cwd.as_deref(), salt);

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
        let mut discriminator = hook_event_name.to_string();

        let event_type = match hook_event_name {
            "SessionStart" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "SessionEnd" => {
                session_ended = true;
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionEnd
            }
            "UserPromptSubmit" | "pre_user_prompt" | "post_user_prompt" => {
                let prompt_opt = payload.prompt.as_deref().or_else(|| {
                    payload
                        .tool_input
                        .as_ref()
                        .and_then(|v| v.get("user_prompt").or_else(|| v.get("prompt")))
                        .and_then(Value::as_str)
                });
                if let Some(prompt_text) = prompt_opt {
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
                let err_str = extract_transient_error_text(payload.error.as_ref(), None);
                if err_str.is_some() || payload.exit_code.is_some_and(|c| c != 0) {
                    let err_class = classify_error_transient(
                        err_str.as_deref().or(Some("non-zero exit code")),
                        false,
                    );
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
            "pre_read_code" | "post_read_code" => {
                tool_category = Some(CanonicalToolCategory::FileRead);
                let fp = payload.file_path.as_deref().or_else(|| {
                    payload
                        .tool_input
                        .as_ref()
                        .and_then(|v| v.get("file_path"))
                        .and_then(Value::as_str)
                });
                if let Some(p) = fp {
                    event_meta.insert(
                        "file_group".to_string(),
                        Value::String(classify_file_group_transient(p).to_string()),
                    );
                }
                if hook_event_name == "pre_read_code" {
                    outcome = EventOutcome::Unknown;
                    NormalizedEventType::ToolStarted
                } else {
                    outcome = EventOutcome::Success;
                    NormalizedEventType::ToolSucceeded
                }
            }
            "pre_write_code" | "post_write_code" => {
                tool_category = Some(CanonicalToolCategory::FileWrite);
                let fp = payload.file_path.as_deref().or_else(|| {
                    payload
                        .tool_input
                        .as_ref()
                        .and_then(|v| v.get("file_path"))
                        .and_then(Value::as_str)
                });
                if let Some(p) = fp {
                    event_meta.insert(
                        "file_group".to_string(),
                        Value::String(classify_file_group_transient(p).to_string()),
                    );
                }
                if hook_event_name == "pre_write_code" {
                    outcome = EventOutcome::Unknown;
                    NormalizedEventType::ToolStarted
                } else {
                    outcome = EventOutcome::Success;
                    NormalizedEventType::ToolSucceeded
                }
            }
            "pre_run_command" | "post_run_command" => {
                let cmd_opt = payload.command.as_deref().or_else(|| {
                    payload
                        .tool_input
                        .as_ref()
                        .and_then(|v| v.get("command_line").or_else(|| v.get("command")))
                        .and_then(Value::as_str)
                });
                let cat = if let Some(cmd) = cmd_opt {
                    let fam = classify_shell_command_transient(cmd);
                    event_meta.insert("command_family".to_string(), Value::String(fam.to_string()));
                    canonical_category_for_command_family(fam)
                } else {
                    CanonicalToolCategory::ShellExecution
                };
                tool_category = Some(cat);
                if hook_event_name == "pre_run_command" {
                    outcome = EventOutcome::Unknown;
                    NormalizedEventType::ToolStarted
                } else {
                    let err_str = extract_transient_error_text(payload.error.as_ref(), None);
                    if err_str.is_some() || payload.exit_code.is_some_and(|c| c != 0) {
                        let err_class = classify_error_transient(
                            err_str.as_deref().or(Some("non-zero exit code")),
                            false,
                        );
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
            }
            "pre_mcp_tool_use" | "post_mcp_tool_use" => {
                tool_category = Some(CanonicalToolCategory::McpExecution);
                event_meta.insert("is_mcp_tool".to_string(), Value::Bool(true));
                if hook_event_name == "pre_mcp_tool_use" {
                    outcome = EventOutcome::Unknown;
                    NormalizedEventType::ToolStarted
                } else if payload.error.is_some() {
                    let err_str = extract_transient_error_text(payload.error.as_ref(), None);
                    event_meta.insert(
                        "error_class".to_string(),
                        Value::String(classify_error_transient(err_str.as_deref(), false).to_string()),
                    );
                    outcome = EventOutcome::Failure;
                    NormalizedEventType::ToolFailed
                } else {
                    outcome = EventOutcome::Success;
                    NormalizedEventType::ToolSucceeded
                }
            }
            "Stop" | "post_cascade_response" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::TurnCompleted
            }
            other => anyhow::bail!("Unsupported Windsurf / Devin Local hook event: {}", other),
        };

        let mut env = EventEnvelope {
            schema_version: CANONICAL_ENVELOPE_VERSION,
            provider_id: PROVIDER_ID.to_string(),
            provider_surface: surface.to_string(),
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
            duration_ms: None,
            session_ended,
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

impl ProviderAdapter for WindsurfDevinAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["windsurf-cascade", "devin-local", "devin"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Windsurf / Devin Local",
            group: "A",
            surfaces: &["devin_local", "windsurf_cascade"],
            integration_method: "Versioned native hooks (~/.config/devin/config.json or ~/.codeium/windsurf/hooks.json)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::Empty,
            session_events: EventSupport::Inferred,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: CASCADE_EVENTS,
            official_docs_url: "https://docs.windsurf.com/windsurf/cascade/hooks",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.config/devin/config.json (Devin Local) or ~/.codeium/windsurf/hooks.json (Cascade)",
            manual_test_status: "Synthetic verified; live Windsurf / Devin Local not manually verified in CI",
            limitations: "Local surfaces only (Devin Cloud excluded). Selects Devin Local config if ~/.config/devin exists, else Windsurf Cascade hooks.json.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let home = dirs::home_dir();
        let devin_dir = home.as_ref().map(|h| h.join(".config").join("devin"));
        let ws_dir = home.as_ref().map(|h| h.join(".codeium").join("windsurf"));
        let devin_bin = binary_in_path("devin");
        let ws_bin = binary_in_path("windsurf");

        if devin_bin.is_some() || devin_dir.as_ref().is_some_and(|p| p.exists()) {
            let cfg = devin_dir.map(|d| d.join("config.json"));
            return DetectionResult {
                provider_id: PROVIDER_ID,
                detected: true,
                detected_version: None,
                detected_surface: Some("devin_local".to_string()),
                evidence: "Detected Devin Local / Devin CLI surface".to_string(),
                config_path: cfg,
            };
        }
        if ws_bin.is_some() || ws_dir.as_ref().is_some_and(|p| p.exists()) {
            let cfg = ws_dir.map(|d| d.join("hooks.json"));
            return DetectionResult {
                provider_id: PROVIDER_ID,
                detected: true,
                detected_version: None,
                detected_surface: Some("windsurf_cascade".to_string()),
                evidence: "Detected Windsurf Cascade (~/.codeium/windsurf)".to_string(),
                config_path: cfg,
            };
        }
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected: false,
            detected_version: None,
            detected_surface: None,
            evidence: "Not detected (no Devin Local or Windsurf config/binary found)".to_string(),
            config_path: self.default_config_path().ok(),
        }
    }

    fn default_config_path(&self) -> Result<PathBuf> {
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        let devin_dir = home.join(".config").join("devin");
        if devin_dir.exists() {
            return Ok(devin_dir.join("config.json"));
        }
        Ok(home.join(".codeium").join("windsurf").join("hooks.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        if is_devin_config_path(config_path) {
            return inspect_matcher_hooks_json(
                PROVIDER_ID,
                "Windsurf / Devin Local",
                config_path,
                DEVIN_LOCAL_EVENTS,
            );
        }

        if !config_path.exists() {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Windsurf / Devin Local".to_string(),
                config_path: config_path.to_path_buf(),
                config_exists: false,
                valid_config: true,
                installed_events: Vec::new(),
                missing_events: CASCADE_EVENTS.iter().map(|s| s.to_string()).collect(),
                referenced_binaries: Vec::new(),
                warnings: Vec::new(),
            };
        }

        let Ok((root, _)) = read_json_object_safe(config_path) else {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Windsurf / Devin Local".to_string(),
                config_path: config_path.to_path_buf(),
                config_exists: true,
                valid_config: false,
                installed_events: Vec::new(),
                missing_events: CASCADE_EVENTS.iter().map(|s| s.to_string()).collect(),
                referenced_binaries: Vec::new(),
                warnings: vec![format!("Malformed JSON in {}", config_path.display())],
            };
        };

        let mut installed = Vec::new();
        let mut missing = Vec::new();
        let mut bins = Vec::new();
        let hooks = root.get("hooks").and_then(Value::as_object);

        for &ev in CASCADE_EVENTS {
            let mut found = false;
            if let Some(arr) = hooks.and_then(|h| h.get(ev)).and_then(Value::as_array) {
                for item in arr {
                    if let Some(cmd) = item.get("command").and_then(Value::as_str) {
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
            if found {
                installed.push(ev.to_string());
            } else {
                missing.push(ev.to_string());
            }
        }

        ProviderInstallStatus {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Windsurf / Devin Local".to_string(),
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
        let surface_label = if is_devin_config_path(config_path) {
            "Devin Local (v1 hooks)"
        } else {
            "Windsurf Cascade (show_output: false)"
        };
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Windsurf / Devin Local".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add Tracepoint {} hooks to {} (preserving unrelated config)",
                surface_label,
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
        if is_devin_config_path(config_path) {
            return install_matcher_hooks_json(
                paths,
                PROVIDER_ID,
                "Windsurf / Devin Local",
                config_path,
                binary_path,
                DEVIN_LOCAL_EVENTS,
                DEVIN_MATCHER_EVENTS,
                dry_run,
                Vec::new(),
            );
        }

        let (mut root, existed) = read_json_object_safe(config_path)?;
        if let Some(h) = root.get("hooks") {
            if !h.is_object() {
                bail!(
                    "Existing \"hooks\" field in {} is not a JSON object; refusing to modify",
                    config_path.display()
                );
            }
        }
        let hooks = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("validated hooks object");

        let mut added = Vec::new();
        let mut already = Vec::new();
        for &ev in CASCADE_EVENTS {
            let arr = hooks
                .entry(ev.to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .with_context(|| format!("Windsurf hook `{}` is not an array", ev))?;
            let has_managed = arr.iter().any(|item| {
                item.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(is_managed_command)
            });
            if has_managed {
                already.push(ev.to_string());
                continue;
            }
            let cmd = format_ingest_command(binary_path, PROVIDER_ID, ev);
            arr.push(json!({
                "command": cmd,
                "show_output": false,
                "timeout": 5000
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
            display_name: "Windsurf / Devin Local".to_string(),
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
        if is_devin_config_path(config_path) {
            return uninstall_matcher_hooks_json(
                paths,
                PROVIDER_ID,
                "Windsurf / Devin Local",
                config_path,
                dry_run,
            );
        }

        if !config_path.exists() {
            return Ok(SetupReport {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Windsurf / Devin Local".to_string(),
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
        if let Some(hooks) = root.get_mut("hooks").and_then(Value::as_object_mut) {
            let keys: Vec<String> = hooks.keys().cloned().collect();
            for ev in keys {
                let mut removed_any = false;
                let mut now_empty = false;
                if let Some(arr) = hooks.get_mut(&ev).and_then(Value::as_array_mut) {
                    let before = arr.len();
                    arr.retain(|item| {
                        !item
                            .get("command")
                            .and_then(Value::as_str)
                            .is_some_and(is_managed_command)
                    });
                    if arr.len() < before {
                        removed_any = true;
                    }
                    now_empty = arr.is_empty();
                }
                if removed_any {
                    removed.push(ev.clone());
                    if now_empty {
                        hooks.remove(&ev);
                    }
                }
            }
        }

        let modified = !removed.is_empty();
        let mut backup_path = None;
        if modified && !dry_run {
            if existed {
                backup_path = Some(create_config_backup(paths, PROVIDER_ID, config_path)?);
            }
            write_json_atomically(config_path, &root)?;
        }

        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Windsurf / Devin Local".to_string(),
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
            "post_run_command",
            r#"{"trajectory_id":"ws-traj-1","agent_action_name":"post_run_command","cwd":"/tmp/tracepoint-test","tool_info":{"command_line":"cargo test"},"exit_code":1,"error":"test failed"}"#,
        )
    }
}
