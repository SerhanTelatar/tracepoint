//! Cursor native hook adapter.
//!
//! Verified against https://cursor.com/docs/hooks
//! Scope: Local Cursor Agent / IDE & Cursor CLI (`~/.cursor/hooks.json`, schema v1).
//! Cursor Cloud Agent is treated as a separate remote surface (unsupported locally).
//!
//! Contract:
//! - Config: `~/.cursor/hooks.json` with `{ "version": 1, "hooks": { "<event>": [{ "command": "..." }] } }`
//! - Stdin: JSON payload (`conversation_id`, `generation_id`, `workspace_roots`, `cwd`, `command`, `file_path`, `status`, ...)
//! - Stdout: `{}\n` JSON with exit code 0 (never exit 2 / never return `permission: "deny"`).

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
    hash_project_id, hash_session_id, hash_turn_id, sanitize_metadata_map,
};
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::common::{
    binary_in_path, create_config_backup, extract_binary_from_command, format_ingest_command,
    is_managed_command, normalize_rfc3339_or_now, read_json_object_safe, write_json_atomically,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "cursor";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "sessionStart",
    "beforeSubmitPrompt",
    "beforeShellExecution",
    "afterShellExecution",
    "afterFileEdit",
    "stop",
];

pub struct CursorAdapter;

#[derive(Debug, Deserialize)]
struct CursorHookPayload {
    #[serde(default)]
    conversation_id: Option<String>,
    #[serde(default)]
    generation_id: Option<String>,
    #[serde(default)]
    hook_event_name: Option<String>,
    #[serde(default)]
    workspace_roots: Option<Vec<String>>,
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
    exit_code: Option<i64>,
    #[serde(default)]
    duration: Option<u64>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

impl CursorAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: CursorHookPayload =
            serde_json::from_str(raw_json).context("Invalid JSON payload for Cursor hook")?;

        let hook_event_name = payload
            .hook_event_name
            .as_deref()
            .or(event_hint)
            .unwrap_or("Unknown");

        let raw_cwd = payload
            .cwd
            .as_deref()
            .or_else(|| payload.workspace_roots.as_ref().and_then(|v| v.first()).map(String::as_str));

        let timestamp = normalize_rfc3339_or_now(payload.timestamp.as_deref());
        let session_id = hash_session_id(PROVIDER_ID, payload.conversation_id.as_deref(), salt);
        let turn_id = payload
            .generation_id
            .as_deref()
            .map(|g| hash_turn_id(g, salt));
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

        let mut tool_category: Option<CanonicalToolCategory> = None;
        let outcome: EventOutcome;
        let mut discriminator = hook_event_name.to_string();

        let event_type = match hook_event_name {
            "sessionStart" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "beforeSubmitPrompt" => {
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
            "beforeShellExecution" => {
                let cat = if let Some(cmd) = payload.command.as_deref() {
                    let fam = classify_shell_command_transient(cmd);
                    event_meta.insert("command_family".to_string(), Value::String(fam.to_string()));
                    canonical_category_for_command_family(fam)
                } else {
                    CanonicalToolCategory::ShellExecution
                };
                tool_category = Some(cat);
                outcome = EventOutcome::Unknown;
                NormalizedEventType::ToolStarted
            }
            "afterShellExecution" => {
                let cat = if let Some(cmd) = payload.command.as_deref() {
                    let fam = classify_shell_command_transient(cmd);
                    event_meta.insert("command_family".to_string(), Value::String(fam.to_string()));
                    canonical_category_for_command_family(fam)
                } else {
                    CanonicalToolCategory::ShellExecution
                };
                tool_category = Some(cat);
                let failed = payload.exit_code.is_some_and(|c| c != 0)
                    || payload
                        .status
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("failed"))
                    || payload.error.is_some();
                if failed {
                    let err_text = payload
                        .error
                        .as_deref()
                        .or(Some("command exited with non-zero exit code"));
                    let err_class = classify_error_transient(err_text, false);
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
            "afterFileEdit" => {
                tool_category = Some(CanonicalToolCategory::FileWrite);
                if let Some(fp) = payload.file_path.as_deref() {
                    let fg = classify_file_group_transient(fp);
                    event_meta.insert("file_group".to_string(), Value::String(fg.to_string()));
                }
                outcome = EventOutcome::Success;
                NormalizedEventType::ToolSucceeded
            }
            "stop" => {
                let aborted = payload
                    .status
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("aborted"));
                if aborted {
                    outcome = EventOutcome::Failure;
                    NormalizedEventType::TurnFailed
                } else {
                    outcome = EventOutcome::Success;
                    NormalizedEventType::TurnCompleted
                }
            }
            other => anyhow::bail!("Unsupported Cursor hook event: {}", other),
        };

        let mut env = EventEnvelope {
            schema_version: CANONICAL_ENVELOPE_VERSION,
            provider_id: PROVIDER_ID.to_string(),
            provider_surface: "ide_agent".to_string(),
            runtime_provider: PROVIDER_ID.to_string(),
            host_application: Some("cursor".to_string()),
            execution_surface: "ide_agent".to_string(),
            provider_version: None,
            provider_session_id: session_id,
            provider_turn_id: turn_id,
            provider_event_id: None,
            event_type: hook_event_name.to_string(),
            normalized_event_type: event_type,
            timestamp,
            project_id,
            tool_category,
            outcome,
            duration_ms: payload.duration,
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

impl ProviderAdapter for CursorAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["cursor-agent", "cursor-ide"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Cursor",
            group: "A",
            surfaces: &["ide_agent", "cli"],
            integration_method: "Native hooks (~/.cursor/hooks.json, schema v1)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::EmptyJsonObject,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://cursor.com/docs/hooks",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.cursor/hooks.json (version 1 flat command arrays)",
            manual_test_status: "Synthetic verified; live Cursor IDE not manually verified in CI",
            limitations: "Local Agent/CLI surfaces only (Cursor Cloud Agent excluded). File edit failures are not emitted separately.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("cursor").or_else(|| binary_in_path("cursor-agent"));
        let cfg = self.default_config_path().ok();
        let cfg_dir_exists = cfg
            .as_ref()
            .and_then(|p| p.parent())
            .is_some_and(Path::exists);
        let detected = bin.is_some() || cfg_dir_exists;
        let evidence = match (bin, cfg_dir_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.cursor configuration directory".to_string(),
            (None, false) => "Not detected (no `cursor` binary or ~/.cursor directory)".to_string(),
        };
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected,
            detected_version: None,
            detected_surface: if detected {
                Some("ide_agent".to_string())
            } else {
                None
            },
            evidence,
            config_path: cfg,
        }
    }

    fn default_config_path(&self) -> Result<PathBuf> {
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        Ok(home.join(".cursor").join("hooks.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        if !config_path.exists() {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Cursor".to_string(),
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
                display_name: "Cursor".to_string(),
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
            display_name: "Cursor".to_string(),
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
            display_name: "Cursor".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add Tracepoint v1 hooks to {} (preserving unrelated Cursor hooks)",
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

        for &ev in SUPPORTED_EVENTS {
            let arr = hooks
                .entry(ev.to_string())
                .or_insert_with(|| Value::Array(Vec::new()))
                .as_array_mut()
                .with_context(|| format!("Cursor hook `{}` is not an array", ev))?;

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
            arr.push(json!({ "command": cmd }));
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
            display_name: "Cursor".to_string(),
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
                display_name: "Cursor".to_string(),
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
            display_name: "Cursor".to_string(),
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
            "afterShellExecution",
            r#"{"conversation_id":"cur-1","generation_id":"gen-1","hook_event_name":"afterShellExecution","workspace_roots":["/tmp/tracepoint-test"],"command":"cargo test","exit_code":1,"duration":420,"status":"error"}"#,
        )
    }
}
