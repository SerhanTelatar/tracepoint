//! Kiro IDE & CLI V3 native hook adapter.
//!
//! Verified against https://kiro.dev/docs/hooks/
//! Installs a standalone V3 (`version: "v1"`) hook file at
//! `~/.kiro/hooks/tracepoint.json` (never modifying other user hook files) and
//! parses both V3 PascalCase (`SessionStart`, `UserPromptSubmit`, `PreToolUse`,
//! `PostToolUse`, `Stop`) and legacy CLI 2.x camelCase (`agentSpawn`,
//! `userPromptSubmit`, `preToolUse`, `postToolUse`, `stop`) payloads.

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::fs;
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

pub const PROVIDER_ID: &str = "kiro";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];

pub struct KiroAdapter;

#[derive(Debug, Deserialize)]
struct KiroPayload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default, alias = "trigger", alias = "event")]
    hook_event_name: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default)]
    tool_name: Option<String>,
    #[serde(default)]
    tool_input: Option<Value>,
    #[serde(default)]
    tool_response: Option<Value>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    exit_code: Option<i64>,
}

impl KiroAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: KiroPayload =
            serde_json::from_str(raw_json).context("Invalid JSON payload for Kiro hook")?;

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
            "SessionStart" | "agentSpawn" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "UserPromptSubmit" | "userPromptSubmit" => {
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
            "PreToolUse" | "preToolUse" => {
                let (cat, _) = extract_canonical_tool_signals(
                    payload.tool_name.as_deref(),
                    payload.tool_input.as_ref(),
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
            "PostToolUse" | "postToolUse" => {
                let (cat, _) = extract_canonical_tool_signals(
                    payload.tool_name.as_deref(),
                    payload.tool_input.as_ref(),
                    None,
                    false,
                    salt,
                    &mut event_meta,
                    &mut discriminator,
                );
                tool_category = Some(cat);
                let res_err = payload
                    .tool_response
                    .as_ref()
                    .and_then(|r| r.get("error"));
                let err_str = extract_transient_error_text(payload.error.as_ref(), res_err);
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
            "Stop" | "stop" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::TurnCompleted
            }
            other => anyhow::bail!("Unsupported Kiro hook event: {}", other),
        };

        let mut env = EventEnvelope {
            schema_version: CANONICAL_ENVELOPE_VERSION,
            provider_id: PROVIDER_ID.to_string(),
            provider_surface: "cli_v3_ide".to_string(),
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

impl ProviderAdapter for KiroAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["kiro-cli", "kiro-ide"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Kiro",
            group: "B",
            surfaces: &["ide", "cli_v3"],
            integration_method: "Standalone V3 hook file (~/.kiro/hooks/tracepoint.json)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::Empty,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://kiro.dev/docs/hooks/",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.kiro/hooks/tracepoint.json (standalone v1 hook manifest)",
            manual_test_status: "Synthetic verified; live Kiro IDE/CLI not manually verified in CI",
            limitations: "Installs V3 standalone hook schema (`version: \"v1\"`); legacy CLI 2.x camelCase payloads are also accepted during ingestion.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("kiro-cli").or_else(|| binary_in_path("kiro"));
        let dir = dirs::home_dir().map(|h| h.join(".kiro"));
        let dir_exists = dir.as_ref().is_some_and(|p| p.exists());
        let detected = bin.is_some() || dir_exists;
        let evidence = match (bin, dir_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.kiro configuration directory".to_string(),
            (None, false) => "Not detected (no `kiro`/`kiro-cli` binary or ~/.kiro directory)".to_string(),
        };
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected,
            detected_version: None,
            detected_surface: if detected {
                Some("cli_v3_ide".to_string())
            } else {
                None
            },
            evidence,
            config_path: self.default_config_path().ok(),
        }
    }

    fn default_config_path(&self) -> Result<PathBuf> {
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        Ok(home.join(".kiro").join("hooks").join("tracepoint.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        if !config_path.exists() {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Kiro".to_string(),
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
                display_name: "Kiro".to_string(),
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
        let arr = root.get("hooks").and_then(Value::as_array);

        for &ev in SUPPORTED_EVENTS {
            let mut found = false;
            if let Some(items) = arr {
                for item in items {
                    let trigger_matches =
                        item.get("trigger").and_then(Value::as_str) == Some(ev);
                    let cmd_opt = item
                        .get("action")
                        .and_then(|a| a.get("command"))
                        .and_then(Value::as_str);
                    if trigger_matches && cmd_opt.is_some_and(is_managed_command) {
                        found = true;
                        if let Some(b) = cmd_opt.and_then(extract_binary_from_command) {
                            if !bins.contains(&b) {
                                bins.push(b);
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
            display_name: "Kiro".to_string(),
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
            display_name: "Kiro".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Write standalone Kiro v1 hook manifest to {} (does not alter other hook files)",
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
        root.entry("version".to_string()).or_insert(json!("v1"));
        let arr = root
            .entry("hooks".to_string())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .with_context(|| format!("Existing `hooks` in {} is not an array", config_path.display()))?;

        let mut added = Vec::new();
        let mut already = Vec::new();
        for &ev in SUPPORTED_EVENTS {
            let exists = arr.iter().any(|item| {
                item.get("trigger").and_then(Value::as_str) == Some(ev)
                    && item
                        .get("action")
                        .and_then(|a| a.get("command"))
                        .and_then(Value::as_str)
                        .is_some_and(is_managed_command)
            });
            if exists {
                already.push(ev.to_string());
                continue;
            }
            let cmd = format_ingest_command(binary_path, PROVIDER_ID, ev);
            let mut entry = json!({
                "name": format!("tracepoint-{}", ev.to_ascii_lowercase()),
                "trigger": ev,
                "action": {
                    "type": "command",
                    "command": cmd
                }
            });
            if matches!(ev, "PreToolUse" | "PostToolUse") {
                entry
                    .as_object_mut()
                    .unwrap()
                    .insert("matcher".to_string(), json!(".*"));
            }
            arr.push(entry);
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
            display_name: "Kiro".to_string(),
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
                display_name: "Kiro".to_string(),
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
        let mut empty_after = false;

        if let Some(arr) = root.get_mut("hooks").and_then(Value::as_array_mut) {
            let mut kept = Vec::new();
            for item in arr.drain(..) {
                let is_managed = item
                    .get("action")
                    .and_then(|a| a.get("command"))
                    .and_then(Value::as_str)
                    .is_some_and(is_managed_command);
                if is_managed {
                    if let Some(t) = item.get("trigger").and_then(Value::as_str) {
                        removed.push(t.to_string());
                    }
                } else {
                    kept.push(item);
                }
            }
            *arr = kept;
            empty_after = arr.is_empty();
        }

        let modified = !removed.is_empty();
        let mut backup_path = None;
        if modified && !dry_run {
            if existed {
                backup_path = Some(create_config_backup(paths, PROVIDER_ID, config_path)?);
            }
            if empty_after
                && config_path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|n| n == "tracepoint.json")
            {
                fs::remove_file(config_path)?;
            } else {
                write_json_atomically(config_path, &root)?;
            }
        }

        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Kiro".to_string(),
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
            r#"{"session_id":"kiro-1","cwd":"/tmp/tracepoint-test","hook_event_name":"PostToolUse","tool_name":"execute_bash","tool_input":{"command":"cargo test"},"exit_code":1,"error":"test failed"}"#,
        )
    }
}
