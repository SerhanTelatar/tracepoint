//! GitHub Copilot CLI native hook adapter.
//!
//! Verified against:
//! https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-hooks
//!
//! Scope: Local GitHub Copilot CLI ONLY.
//! Copilot coding agent (cloud) and VS Code Copilot agent are distinct surfaces
//! with different execution models and are NOT conflated with CLI hooks.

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

pub const PROVIDER_ID: &str = "copilot";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "sessionStart",
    "userPromptSubmitted",
    "preToolUse",
    "postToolUse",
];

pub struct CopilotCliAdapter;

#[derive(Debug, Deserialize)]
struct CopilotPayload {
    #[serde(default, alias = "sessionId")]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default, alias = "hookEventName", alias = "event")]
    hook_event_name: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default, alias = "toolName")]
    tool_name: Option<String>,
    #[serde(default, alias = "toolArgs")]
    tool_args: Option<Value>,
    #[serde(default, alias = "toolResult")]
    tool_result: Option<Value>,
    #[serde(default)]
    error: Option<Value>,
}

impl CopilotCliAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: CopilotPayload = serde_json::from_str(raw_json)
            .context("Invalid JSON payload for GitHub Copilot CLI hook")?;

        let hook_event_name = payload
            .hook_event_name
            .as_deref()
            .or(event_hint)
            .unwrap_or("Unknown");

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
        let outcome: EventOutcome;
        let mut discriminator = hook_event_name.to_string();

        let event_type = match hook_event_name {
            "sessionStart" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "userPromptSubmitted" => {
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
            "preToolUse" => {
                let (cat, _) = extract_canonical_tool_signals(
                    payload.tool_name.as_deref(),
                    payload.tool_args.as_ref(),
                    None,
                    false,
                    salt,
                    &mut event_meta,
                    &mut discriminator,
                );
                tool_category = Some(cat);
                outcome = EventOutcome::Unknown;
                NormalizedEventType::ToolStarted
            }
            "postToolUse" => {
                let (cat, _) = extract_canonical_tool_signals(
                    payload.tool_name.as_deref(),
                    payload.tool_args.as_ref(),
                    None,
                    false,
                    salt,
                    &mut event_meta,
                    &mut discriminator,
                );
                tool_category = Some(cat);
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
            other => anyhow::bail!("Unsupported Copilot CLI hook event: {}", other),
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

impl ProviderAdapter for CopilotCliAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["github-copilot", "copilot-cli"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "GitHub Copilot CLI",
            group: "B",
            surfaces: &["cli"],
            integration_method: "Native hooks (~/.copilot/hooks.json, version 1)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::EmptyJsonObject,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-hooks",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.copilot/hooks.json (or project .github/hooks/tracepoint.json via --config-path)",
            manual_test_status: "Synthetic verified; live Copilot CLI not manually verified in CI",
            limitations: "Covers Copilot CLI only; VS Code inline Copilot agent and Copilot cloud coding agent are separate surfaces.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("copilot").or_else(|| binary_in_path("gh"));
        let cfg = self.default_config_path().ok();
        let dir_exists = cfg
            .as_ref()
            .and_then(|p| p.parent())
            .is_some_and(Path::exists);
        let copilot_bin = binary_in_path("copilot");
        let detected = copilot_bin.is_some() || dir_exists;
        let evidence = match (copilot_bin, dir_exists, bin) {
            (Some(b), _, _) => format!("Found binary {}", b.display()),
            (None, true, _) => "Found ~/.copilot configuration directory".to_string(),
            (None, false, Some(_)) => {
                "Not detected (found `gh`, but no standalone `copilot` binary or ~/.copilot dir)"
                    .to_string()
            }
            _ => "Not detected (no `copilot` binary or ~/.copilot directory)".to_string(),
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
        Ok(home.join(".copilot").join("hooks.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        if !config_path.exists() {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "GitHub Copilot CLI".to_string(),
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
                display_name: "GitHub Copilot CLI".to_string(),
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
        let hooks = root.get("hooks").and_then(Value::as_object);

        for &ev in SUPPORTED_EVENTS {
            let mut found = false;
            if let Some(arr) = hooks.and_then(|h| h.get(ev)).and_then(Value::as_array) {
                for item in arr {
                    let cmd_opt = item
                        .get("bash")
                        .or_else(|| item.get("powershell"))
                        .or_else(|| item.get("command"))
                        .and_then(Value::as_str);
                    if let Some(cmd) = cmd_opt {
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
            display_name: "GitHub Copilot CLI".to_string(),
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
            display_name: "GitHub Copilot CLI".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add Tracepoint v1 command hooks (bash/powershell) to {}",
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
        root.entry("version".to_string()).or_insert(json!(1));
        if let Some(h) = root.get("hooks") {
            if !h.is_object() {
                bail!("Existing \"hooks\" in {} is not a JSON object", config_path.display());
            }
        }
        let hooks = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("validated hooks");

        let mut added = Vec::new();
        let mut already = Vec::new();
        for &ev in SUPPORTED_EVENTS {
            let arr = hooks
                .entry(ev.to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .with_context(|| format!("Copilot hook `{}` is not an array", ev))?;

            let has_managed = arr.iter().any(|item| {
                item.get("bash")
                    .or_else(|| item.get("command"))
                    .and_then(Value::as_str)
                    .is_some_and(is_managed_command)
            });
            if has_managed {
                already.push(ev.to_string());
                continue;
            }
            let cmd = format_ingest_command(binary_path, PROVIDER_ID, ev);
            arr.push(json!({
                "type": "command",
                "bash": cmd,
                "powershell": cmd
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
            display_name: "GitHub Copilot CLI".to_string(),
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
                display_name: "GitHub Copilot CLI".to_string(),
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
                        let b = item
                            .get("bash")
                            .or_else(|| item.get("command"))
                            .and_then(Value::as_str)
                            .is_some_and(is_managed_command);
                        !b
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
            display_name: "GitHub Copilot CLI".to_string(),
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
            "postToolUse",
            r#"{"sessionId":"cop-1","cwd":"/tmp/tracepoint-test","timestamp":"2026-12-13T10:00:00Z","hookEventName":"postToolUse","toolName":"bash","toolArgs":{"command":"cargo test"},"toolResult":{"error":"test failed"}}"#,
        )
    }
}
