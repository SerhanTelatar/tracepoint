//! Cline native executable hook adapter.
//!
//! Verified against https://github.com/cline/cline/blob/main/.clinerules/hooks/README.md
//! Global hooks live in `~/Documents/Cline/Hooks/` as extensionless executable
//! scripts named after the exact event (`TaskStart`, `UserPromptSubmit`,
//! `PreToolUse`, `PostToolUse`, `TaskComplete`, `TaskCancel`).
//!
//! Contract:
//! - Stdin: JSON payload (`taskId`, `workspaceRoots`, `toolName`, `parameters`, `durationMs`, `success`, ...)
//! - Stdout: `{"cancel":false}\n` JSON object so Cline never cancels an action.
//! - Safety: Never overwrites an existing user hook script that lacks `# Managed by Tracepoint`.

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Map, Value};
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
    create_config_backup, extract_canonical_tool_signals, extract_transient_error_text,
    format_ingest_command, normalize_rfc3339_or_now, MANAGED_HEADER,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "cline";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "TaskStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "TaskComplete",
    "TaskCancel",
];

pub struct ClineAdapter;

#[derive(Debug, Deserialize)]
struct ClinePayload {
    #[serde(default, alias = "taskId")]
    task_id: Option<String>,
    #[serde(default, alias = "hookName", alias = "event")]
    hook_event_name: Option<String>,
    #[serde(default, alias = "workspaceRoots")]
    workspace_roots: Option<Vec<String>>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default)]
    prompt: Option<String>,
    #[serde(default, alias = "toolName")]
    tool_name: Option<String>,
    #[serde(default, alias = "parameters")]
    tool_input: Option<Value>,
    #[serde(default)]
    success: Option<bool>,
    #[serde(default, alias = "durationMs")]
    duration_ms: Option<u64>,
    #[serde(default)]
    error: Option<Value>,
}

fn render_cline_script(binary_path: &Path, event_name: &str) -> String {
    let cmd = format_ingest_command(binary_path, PROVIDER_ID, event_name);
    format!(
        "#!/usr/bin/env sh\n# {header}\n# Fail-open Cline hook wrapper forwarding event metadata to Tracepoint.\n{cmd} || printf '{{\"cancel\":false}}\\n'\n",
        header = MANAGED_HEADER,
        cmd = cmd
    )
}

#[cfg(unix)]
fn set_executable_mode(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_executable_mode(_path: &Path) -> Result<()> {
    Ok(())
}

impl ClineAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: ClinePayload =
            serde_json::from_str(raw_json).context("Invalid JSON payload for Cline hook")?;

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
        let session_id = hash_session_id(PROVIDER_ID, payload.task_id.as_deref(), salt);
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
        let mut session_ended = false;
        let mut session_end_reason = None;
        let mut discriminator = hook_event_name.to_string();

        let event_type = match hook_event_name {
            "TaskStart" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "TaskComplete" => {
                session_ended = true;
                session_end_reason = Some("exit".to_string());
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionEnd
            }
            "TaskCancel" => {
                session_ended = true;
                session_end_reason = Some("other".to_string());
                outcome = EventOutcome::Interrupted;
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
            "PostToolUse" => {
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
                let err_str = extract_transient_error_text(payload.error.as_ref(), None);
                if payload.success == Some(false) || err_str.is_some() {
                    let err_class = classify_error_transient(
                        err_str.as_deref().or(Some("tool execution failed")),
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
            other => anyhow::bail!("Unsupported Cline hook event: {}", other),
        };

        let mut env = EventEnvelope {
            schema_version: CANONICAL_ENVELOPE_VERSION,
            provider_id: PROVIDER_ID.to_string(),
            provider_surface: "vscode_extension".to_string(),
            runtime_provider: PROVIDER_ID.to_string(),
            host_application: Some("vscode".to_string()),
            execution_surface: "ide_extension".to_string(),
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
            duration_ms: payload.duration_ms,
            session_ended,
            session_end_reason,
            session_metadata: Map::new(),
            metadata: sanitize_metadata_map(event_meta),
            dedup_key: None,
            discriminator,
        };
        env.dedup_key = compute_exact_dedup_key(&env);
        Ok(env)
    }
}

impl ProviderAdapter for ClineAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["cline-vscode"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Cline",
            group: "B",
            surfaces: &["vscode_extension"],
            integration_method: "Executable hook scripts (~/Documents/Cline/Hooks/<Event>)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::ClineContinueJson,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::DirectlyObserved,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://github.com/cline/cline/blob/main/.clinerules/hooks/README.md",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux (POSIX shell scripts)",
            config_description: "~/Documents/Cline/Hooks/ directory (extensionless executable scripts)",
            manual_test_status: "Synthetic verified; live Cline VS Code extension not manually verified in CI",
            limitations: "Requires Cline v3.36+. Refuses to overwrite existing non-Tracepoint user hook scripts.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let dir = self.default_config_path().ok();
        let cline_root = dir.as_ref().and_then(|p| p.parent());
        let detected = cline_root.is_some_and(Path::exists);
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected,
            detected_version: None,
            detected_surface: if detected {
                Some("vscode_extension".to_string())
            } else {
                None
            },
            evidence: if detected {
                "Found ~/Documents/Cline directory".to_string()
            } else {
                "Not detected (~/Documents/Cline directory not found)".to_string()
            },
            config_path: dir,
        }
    }

    fn default_config_path(&self) -> Result<PathBuf> {
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        Ok(home.join("Documents").join("Cline").join("Hooks"))
    }

    fn inspect_status(&self, config_dir: &Path) -> ProviderInstallStatus {
        let mut installed = Vec::new();
        let mut missing = Vec::new();
        let mut warnings = Vec::new();
        for &ev in SUPPORTED_EVENTS {
            let script = config_dir.join(ev);
            if script.exists() {
                let text = fs::read_to_string(&script).unwrap_or_default();
                if text.contains(MANAGED_HEADER) {
                    installed.push(ev.to_string());
                } else {
                    missing.push(ev.to_string());
                    warnings.push(format!(
                        "Custom user hook exists at {}; Tracepoint will not overwrite it.",
                        script.display()
                    ));
                }
            } else {
                missing.push(ev.to_string());
            }
        }
        ProviderInstallStatus {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Cline".to_string(),
            config_path: config_dir.to_path_buf(),
            config_exists: config_dir.exists(),
            valid_config: true,
            installed_events: installed,
            missing_events: missing,
            referenced_binaries: Vec::new(),
            warnings,
        }
    }

    fn plan_install(&self, config_dir: &Path, _binary_path: &Path) -> Result<InstallPlan> {
        let status = self.inspect_status(config_dir);
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Cline".to_string(),
            target_path: config_dir.to_path_buf(),
            action_summary: format!(
                "Create executable Tracepoint hook scripts inside {} (skipping any existing user scripts)",
                config_dir.display()
            ),
            events_to_configure: status.missing_events,
            warnings: status.warnings,
        })
    }

    fn install(
        &self,
        paths: &TracepointPaths,
        config_dir: &Path,
        binary_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        let mut added = Vec::new();
        let mut already = Vec::new();
        let mut warnings = Vec::new();
        let mut backup_path = None;

        if !dry_run {
            fs::create_dir_all(config_dir)?;
        }

        for &ev in SUPPORTED_EVENTS {
            let script_path = config_dir.join(ev);
            let desired = render_cline_script(binary_path, ev);
            if script_path.exists() {
                let existing = fs::read_to_string(&script_path).unwrap_or_default();
                if !existing.contains(MANAGED_HEADER) {
                    warnings.push(format!(
                        "Skipped {} because an existing non-Tracepoint script is present.",
                        script_path.display()
                    ));
                    continue;
                }
                if existing == desired {
                    already.push(ev.to_string());
                    continue;
                }
                if !dry_run {
                    backup_path = Some(create_config_backup(paths, PROVIDER_ID, &script_path)?);
                }
            }

            if !dry_run {
                fs::write(&script_path, desired)?;
                set_executable_mode(&script_path)?;
            }
            added.push(ev.to_string());
        }

        let modified = !added.is_empty();
        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Cline".to_string(),
            config_path: config_dir.to_path_buf(),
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
        config_dir: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        let mut removed = Vec::new();
        let mut warnings = Vec::new();
        let mut backup_path = None;

        if !config_dir.exists() {
            return Ok(SetupReport {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Cline".to_string(),
                config_path: config_dir.to_path_buf(),
                dry_run,
                backup_path: None,
                added_events: Vec::new(),
                already_installed_events: Vec::new(),
                removed_events: Vec::new(),
                warnings: vec![format!("{} does not exist.", config_dir.display())],
                modified: false,
            });
        }

        for &ev in SUPPORTED_EVENTS {
            let script_path = config_dir.join(ev);
            if !script_path.exists() {
                continue;
            }
            let content = fs::read_to_string(&script_path).unwrap_or_default();
            if content.contains(MANAGED_HEADER) {
                if !dry_run {
                    backup_path = Some(create_config_backup(paths, PROVIDER_ID, &script_path)?);
                    fs::remove_file(&script_path)?;
                }
                removed.push(ev.to_string());
            } else {
                warnings.push(format!(
                    "Preserved non-Tracepoint script {}",
                    script_path.display()
                ));
            }
        }

        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Cline".to_string(),
            config_path: config_dir.to_path_buf(),
            dry_run,
            backup_path,
            added_events: Vec::new(),
            already_installed_events: Vec::new(),
            removed_events: removed.clone(),
            warnings,
            modified: !removed.is_empty(),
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
            r#"{"taskId":"cline-task-1","hookName":"PostToolUse","workspaceRoots":["/tmp/tracepoint-test"],"toolName":"execute_command","parameters":{"command":"cargo test"},"success":false,"durationMs":310,"error":"test failed"}"#,
        )
    }
}
