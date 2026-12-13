//! Pi Coding Agent native Extension API adapter.
//!
//! Verified against https://docs.pi.dev/latest/extensions
//! Installs a lightweight, zero-dependency TypeScript extension at
//! `~/.pi/agent/extensions/tracepoint.ts` using `pi.on(...)` for
//! `session_start`, `agent_start`, `tool_call`, and `tool_result`, forwarding
//! minimal sanitized JSON asynchronously to `tracepoint ingest pi` (fail-open).

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::database::models::{CanonicalToolCategory, EventOutcome, NormalizedEventType};
use crate::ingestion::deduplication::compute_exact_dedup_key;
use crate::ingestion::envelope::{EventEnvelope, CANONICAL_ENVELOPE_VERSION};
use crate::privacy::{
    classify_error_transient, hash_project_id, hash_session_id, sanitize_metadata_map,
};
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::common::{
    binary_in_path, create_config_backup, extract_canonical_tool_signals,
    extract_transient_error_text, normalize_rfc3339_or_now, MANAGED_HEADER,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "pi";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "session_start",
    "agent_start",
    "tool_call",
    "tool_result",
];

pub struct PiAdapter;

#[derive(Debug, Deserialize)]
struct PiPayload {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default, alias = "event")]
    event_type: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default, alias = "tool")]
    tool_name: Option<String>,
    #[serde(default, alias = "args", alias = "input")]
    tool_input: Option<Value>,
    #[serde(default, alias = "toolCallId")]
    call_id: Option<String>,
    #[serde(default, alias = "isError")]
    is_error: Option<bool>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    duration_ms: Option<u64>,
}

fn render_pi_extension(binary_path: &Path) -> String {
    let escaped_bin = serde_json::to_string(&binary_path.to_string_lossy())
        .unwrap_or_else(|_| "\"tracepoint\"".to_string());
    format!(
        r#"// {header} (--managed-by tracepoint)
// Lightweight, zero-dependency Pi Coding Agent extension forwarding only
// minimal lifecycle & tool metadata to local `tracepoint`.
import {{ spawn }} from "node:child_process";

const TRACEPOINT_BIN = {bin};

function emit(eventName: string, payload: Record<string, unknown>): void {{
  try {{
    const child = spawn(
      TRACEPOINT_BIN,
      ["ingest", "pi", "--event", eventName, "--managed-by", "tracepoint"],
      {{ stdio: ["pipe", "ignore", "ignore"], detached: false }}
    );
    child.on("error", () => {{}});
    if (child.stdin) {{
      child.stdin.end(JSON.stringify({{
        event: eventName,
        timestamp: new Date().toISOString(),
        ...payload,
      }}));
    }}
  }} catch (_) {{
    // Fail open: never disrupt Pi
  }}
}}

export default function (pi: any) {{
  const sessionId = `pi-${{process.pid}}`;

  pi.on("session_start", async (_event: any, ctx: any) => {{
    emit("session_start", {{ session_id: sessionId, cwd: ctx?.cwd || process.cwd() }});
  }});

  pi.on("agent_start", async (_event: any, ctx: any) => {{
    emit("agent_start", {{ session_id: sessionId, cwd: ctx?.cwd || process.cwd() }});
  }});

  pi.on("tool_call", async (event: any, ctx: any) => {{
    const toolName = typeof event?.tool === "string" ? event.tool : event?.toolName;
    emit("tool_call", {{
      session_id: sessionId,
      cwd: ctx?.cwd || process.cwd(),
      tool: toolName,
      toolCallId: event?.toolCallId,
      args: toolName === "bash" ? {{ command: event?.input?.command }} : undefined,
    }});
  }});

  pi.on("tool_result", async (event: any, ctx: any) => {{
    const toolName = typeof event?.tool === "string" ? event.tool : event?.toolName;
    emit("tool_result", {{
      session_id: sessionId,
      cwd: ctx?.cwd || process.cwd(),
      tool: toolName,
      toolCallId: event?.toolCallId,
      isError: Boolean(event?.isError),
      error: event?.isError ? String(event?.error || "tool_error").slice(0, 200) : undefined,
    }});
  }});
}}
"#,
        header = MANAGED_HEADER,
        bin = escaped_bin
    )
}

impl PiAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: PiPayload = serde_json::from_str(raw_json)
            .context("Invalid JSON payload for Pi Coding Agent extension event")?;

        let raw_event = payload
            .event_type
            .as_deref()
            .or(event_hint)
            .unwrap_or("Unknown");

        let timestamp = normalize_rfc3339_or_now(payload.timestamp.as_deref());
        let session_id = hash_session_id(PROVIDER_ID, payload.session_id.as_deref(), salt);
        let project_id = hash_project_id(payload.cwd.as_deref(), salt);

        let mut event_meta = Map::new();
        event_meta.insert(
            "provider_event".to_string(),
            Value::String(raw_event.to_string()),
        );
        event_meta.insert(
            "basis".to_string(),
            Value::String("directly_observed".to_string()),
        );

        let mut tool_category: Option<CanonicalToolCategory> = None;
        let mut provider_event_id: Option<String> = None;
        let outcome: EventOutcome;
        let mut discriminator = raw_event.to_string();

        let event_type = match raw_event {
            "session_start" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "agent_start" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::PromptSubmitted
            }
            "tool_call" => {
                let (cat, pevt) = extract_canonical_tool_signals(
                    payload.tool_name.as_deref(),
                    payload.tool_input.as_ref(),
                    payload.call_id.as_deref(),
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
            "tool_result" => {
                let (cat, pevt) = extract_canonical_tool_signals(
                    payload.tool_name.as_deref(),
                    payload.tool_input.as_ref(),
                    payload.call_id.as_deref(),
                    false,
                    salt,
                    &mut event_meta,
                    &mut discriminator,
                );
                tool_category = Some(cat);
                provider_event_id = pevt;
                let err_str = extract_transient_error_text(payload.error.as_ref(), None);
                if payload.is_error == Some(true) || err_str.is_some() {
                    let err_class = classify_error_transient(
                        err_str.as_deref().or(Some("tool error")),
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
            other => anyhow::bail!("Unsupported Pi extension event: {}", other),
        };

        let mut env = EventEnvelope {
            schema_version: CANONICAL_ENVELOPE_VERSION,
            provider_id: PROVIDER_ID.to_string(),
            provider_surface: "extension_api".to_string(),
            runtime_provider: PROVIDER_ID.to_string(),
            host_application: None,
            execution_surface: "plugin_api".to_string(),
            provider_version: None,
            provider_session_id: session_id,
            provider_turn_id: None,
            provider_event_id,
            event_type: raw_event.to_string(),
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

impl ProviderAdapter for PiAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["pi-coding-agent", "pi-agent"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Pi Coding Agent",
            group: "B",
            surfaces: &["cli"],
            integration_method: "Native Extension API (~/.pi/agent/extensions/tracepoint.ts)",
            status: SupportStatus::PluginApi,
            stdout_contract: StdoutContract::Empty,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::Inferred,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::DirectlyObserved,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://docs.pi.dev/latest/extensions",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.pi/agent/extensions/tracepoint.ts (zero-dependency TS extension)",
            manual_test_status: "Synthetic verified; live Pi Coding Agent not manually verified in CI",
            limitations: "Zero external runtime packages; spawns local `tracepoint ingest pi` asynchronously.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("pi");
        let dir = dirs::home_dir().map(|h| h.join(".pi"));
        let dir_exists = dir.as_ref().is_some_and(|p| p.exists());
        let detected = bin.is_some() || dir_exists;
        let evidence = match (bin, dir_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.pi configuration directory".to_string(),
            (None, false) => "Not detected (no `pi` binary or ~/.pi directory)".to_string(),
        };
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected,
            detected_version: None,
            detected_surface: if detected {
                Some("extension_api".to_string())
            } else {
                None
            },
            evidence,
            config_path: self.default_config_path().ok(),
        }
    }

    fn default_config_path(&self) -> Result<PathBuf> {
        let home = dirs::home_dir().context("Unable to determine home directory")?;
        Ok(home
            .join(".pi")
            .join("agent")
            .join("extensions")
            .join("tracepoint.ts"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        if !config_path.exists() {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Pi Coding Agent".to_string(),
                config_path: config_path.to_path_buf(),
                config_exists: false,
                valid_config: true,
                installed_events: Vec::new(),
                missing_events: SUPPORTED_EVENTS.iter().map(|s| s.to_string()).collect(),
                referenced_binaries: Vec::new(),
                warnings: Vec::new(),
            };
        }

        let content = fs::read_to_string(config_path).unwrap_or_default();
        if content.contains(MANAGED_HEADER) {
            ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Pi Coding Agent".to_string(),
                config_path: config_path.to_path_buf(),
                config_exists: true,
                valid_config: true,
                installed_events: SUPPORTED_EVENTS.iter().map(|s| s.to_string()).collect(),
                missing_events: Vec::new(),
                referenced_binaries: Vec::new(),
                warnings: Vec::new(),
            }
        } else {
            ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "Pi Coding Agent".to_string(),
                config_path: config_path.to_path_buf(),
                config_exists: true,
                valid_config: false,
                installed_events: Vec::new(),
                missing_events: SUPPORTED_EVENTS.iter().map(|s| s.to_string()).collect(),
                referenced_binaries: Vec::new(),
                warnings: vec![format!(
                    "{} exists but is not Tracepoint-managed; refusing to overwrite.",
                    config_path.display()
                )],
            }
        }
    }

    fn plan_install(&self, config_path: &Path, _binary_path: &Path) -> Result<InstallPlan> {
        let status = self.inspect_status(config_path);
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Pi Coding Agent".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Install standalone Tracepoint Pi extension at {}",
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
        let desired = render_pi_extension(binary_path);
        let mut backup_path = None;
        if config_path.exists() {
            let existing = fs::read_to_string(config_path)?;
            if !existing.contains(MANAGED_HEADER) {
                bail!(
                    "{} already exists and was not created by Tracepoint; refusing to overwrite",
                    config_path.display()
                );
            }
            if existing == desired {
                return Ok(SetupReport {
                    provider_id: PROVIDER_ID.to_string(),
                    display_name: "Pi Coding Agent".to_string(),
                    config_path: config_path.to_path_buf(),
                    dry_run,
                    backup_path: None,
                    added_events: Vec::new(),
                    already_installed_events: SUPPORTED_EVENTS
                        .iter()
                        .map(|s| s.to_string())
                        .collect(),
                    removed_events: Vec::new(),
                    warnings: Vec::new(),
                    modified: false,
                });
            }
            if !dry_run {
                backup_path = Some(create_config_backup(paths, PROVIDER_ID, config_path)?);
            }
        }

        if !dry_run {
            if let Some(parent) = config_path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(config_path, desired)?;
        }

        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Pi Coding Agent".to_string(),
            config_path: config_path.to_path_buf(),
            dry_run,
            backup_path,
            added_events: SUPPORTED_EVENTS.iter().map(|s| s.to_string()).collect(),
            already_installed_events: Vec::new(),
            removed_events: Vec::new(),
            warnings: Vec::new(),
            modified: true,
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
                display_name: "Pi Coding Agent".to_string(),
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

        let content = fs::read_to_string(config_path)?;
        if !content.contains(MANAGED_HEADER) {
            bail!(
                "{} is not Tracepoint-managed; refusing to remove",
                config_path.display()
            );
        }

        let mut backup_path = None;
        if !dry_run {
            backup_path = Some(create_config_backup(paths, PROVIDER_ID, config_path)?);
            fs::remove_file(config_path)?;
        }

        Ok(SetupReport {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Pi Coding Agent".to_string(),
            config_path: config_path.to_path_buf(),
            dry_run,
            backup_path,
            added_events: Vec::new(),
            already_installed_events: Vec::new(),
            removed_events: SUPPORTED_EVENTS.iter().map(|s| s.to_string()).collect(),
            warnings: Vec::new(),
            modified: true,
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
            "tool_result",
            r#"{"session_id":"pi-1","cwd":"/tmp/tracepoint-test","event":"tool_result","tool":"bash","toolCallId":"pi_call_1","args":{"command":"cargo test"},"isError":true,"error":"test failed"}"#,
        )
    }
}
