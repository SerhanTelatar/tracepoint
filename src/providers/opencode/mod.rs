//! OpenCode Plugin API adapter.
//!
//! Verified against https://opencode.ai/docs/build/plugins/
//! OpenCode uses a JS/TS event-driven plugin API (`~/.config/opencode/plugins/`)
//! rather than stdin/stdout command hooks. Tracepoint installs a standalone,
//! zero-dependency JS plugin (`~/.config/opencode/plugins/tracepoint.js`) that
//! listens to `session.created`, `session.deleted`, `session.error`,
//! `tool.execute.before`, and `tool.execute.after`, and forwards ONLY minimal
//! sanitized JSON asynchronously to `tracepoint ingest opencode` (fail-open).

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

pub const PROVIDER_ID: &str = "opencode";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "session.created",
    "session.deleted",
    "session.error",
    "tool.execute.before",
    "tool.execute.after",
];

pub struct OpenCodeAdapter;

#[derive(Debug, Deserialize)]
struct OpenCodePayload {
    #[serde(default, alias = "sessionID")]
    session_id: Option<String>,
    #[serde(default, alias = "directory")]
    cwd: Option<String>,
    #[serde(default, alias = "type")]
    event_type: Option<String>,
    #[serde(default)]
    timestamp: Option<String>,
    #[serde(default, alias = "tool")]
    tool_name: Option<String>,
    #[serde(default, alias = "args")]
    tool_input: Option<Value>,
    #[serde(default, alias = "callID")]
    call_id: Option<String>,
    #[serde(default)]
    error: Option<Value>,
    #[serde(default)]
    duration_ms: Option<u64>,
}

fn render_opencode_plugin(binary_path: &Path) -> String {
    let escaped_bin = serde_json::to_string(&binary_path.to_string_lossy())
        .unwrap_or_else(|_| "\"tracepoint\"".to_string());
    format!(
        r#"// {header} (--managed-by tracepoint)
// Lightweight, privacy-preserving OpenCode plugin forwarding only event
// metadata to the local `tracepoint` binary. Never persists prompts or code.
import {{ spawn }} from "node:child_process";

const TRACEPOINT_BIN = {bin};

function emit(eventType, payload) {{
  try {{
    const child = spawn(
      TRACEPOINT_BIN,
      ["ingest", "opencode", "--event", eventType, "--managed-by", "tracepoint"],
      {{ stdio: ["pipe", "ignore", "ignore"], detached: false }}
    );
    child.on("error", () => {{}});
    if (child.stdin) {{
      child.stdin.end(JSON.stringify({{
        type: eventType,
        timestamp: new Date().toISOString(),
        ...payload
      }}));
    }}
  }} catch (_) {{
    // Fail open: never interrupt OpenCode
  }}
}}

// Only what `tracepoint ingest` classifies; it discards these values after reading them.
function toolArgs(tool, args) {{
  if (tool === "bash" && args?.command) return {{ command: String(args.command) }};
  if (tool === "skill" && args?.name) return {{ name: String(args.name) }};
  return undefined;
}}

// The after hook may omit the arguments, so they are kept in memory from the before hook.
const pending = new Map();

export const TracepointPlugin = async (context) => {{
  const cwd = context?.directory || context?.worktree || process.cwd();
  return {{
    event: async ({{ event }}) => {{
      if (!event || !event.type) return;
      if (event.type === "session.created" || event.type === "session.deleted" || event.type === "session.error") {{
        emit(event.type, {{
          sessionID: event.data?.sessionID || event.properties?.info?.id || "opencode",
          cwd,
          error: event.type === "session.error" ? String(event.data?.error || "session_error").slice(0, 200) : undefined
        }});
      }}
    }},
    "tool.execute.before": async (input, output) => {{
      const args = toolArgs(input?.tool, output?.args ?? input?.args);
      if (input?.callID && args) {{
        // Bounded: a call that never finishes must not accumulate.
        if (pending.size >= 256) pending.delete(pending.keys().next().value);
        pending.set(input.callID, args);
      }}
      emit("tool.execute.before", {{
        sessionID: input?.sessionID || "opencode",
        callID: input?.callID,
        cwd,
        tool: input?.tool,
        args
      }});
    }},
    "tool.execute.after": async (input, output) => {{
      const args = toolArgs(input?.tool, input?.args) ?? pending.get(input?.callID);
      pending.delete(input?.callID);
      const exit = output?.metadata?.exit;
      const error = output?.error
        ? String(output.error?.message ?? output.error).slice(0, 200)
        : typeof exit === "number" && exit !== 0
          ? `exit code ${{exit}}`
          : undefined;
      emit("tool.execute.after", {{
        sessionID: input?.sessionID || "opencode",
        callID: input?.callID,
        cwd,
        tool: input?.tool,
        args,
        error
      }});
    }}
  }};
}};

export default TracepointPlugin;
"#,
        header = MANAGED_HEADER,
        bin = escaped_bin
    )
}

impl OpenCodeAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        let payload: OpenCodePayload = serde_json::from_str(raw_json)
            .context("Invalid JSON payload for OpenCode plugin event")?;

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
        let mut session_ended = false;
        let mut discriminator = raw_event.to_string();

        let event_type = match raw_event {
            "session.created" => {
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionStart
            }
            "session.deleted" => {
                session_ended = true;
                outcome = EventOutcome::Success;
                NormalizedEventType::SessionEnd
            }
            "session.error" => {
                let err_str = extract_transient_error_text(payload.error.as_ref(), None);
                let err_class = classify_error_transient(err_str.as_deref(), false);
                event_meta.insert(
                    "error_class".to_string(),
                    Value::String(err_class.to_string()),
                );
                outcome = EventOutcome::Failure;
                NormalizedEventType::TurnFailed
            }
            "tool.execute.before" => {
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
            "tool.execute.after" => {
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
            other => anyhow::bail!("Unsupported OpenCode plugin event: {}", other),
        };

        let mut env = EventEnvelope {
            schema_version: CANONICAL_ENVELOPE_VERSION,
            provider_id: PROVIDER_ID.to_string(),
            provider_surface: "plugin_api".to_string(),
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

impl ProviderAdapter for OpenCodeAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["opencode-cli"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "OpenCode",
            group: "B",
            surfaces: &["cli", "desktop"],
            integration_method: "Native Plugin API (~/.config/opencode/plugins/tracepoint.js)",
            status: SupportStatus::PluginApi,
            stdout_contract: StdoutContract::Empty,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::Unavailable,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::DirectlyObserved,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://opencode.ai/docs/build/plugins/",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.config/opencode/plugins/tracepoint.js (zero-dependency JS plugin)",
            manual_test_status: "Synthetic verified; live OpenCode runtime not manually verified in CI",
            limitations: "Plugin spawns `tracepoint ingest opencode` asynchronously; does not assume stdin/stdout hook protocol.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("opencode");
        let dir = dirs::home_dir().map(|h| h.join(".config").join("opencode"));
        let dir_exists = dir.as_ref().is_some_and(|p| p.exists());
        let detected = bin.is_some() || dir_exists;
        let evidence = match (bin, dir_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.config/opencode directory".to_string(),
            (None, false) => "Not detected (no `opencode` binary or ~/.config/opencode)".to_string(),
        };
        DetectionResult {
            provider_id: PROVIDER_ID,
            detected,
            detected_version: None,
            detected_surface: if detected {
                Some("plugin_api".to_string())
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
            .join(".config")
            .join("opencode")
            .join("plugins")
            .join("tracepoint.js"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        if !config_path.exists() {
            return ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "OpenCode".to_string(),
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
        let is_managed = content.contains(MANAGED_HEADER);
        if is_managed {
            ProviderInstallStatus {
                provider_id: PROVIDER_ID.to_string(),
                display_name: "OpenCode".to_string(),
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
                display_name: "OpenCode".to_string(),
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
            display_name: "OpenCode".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Install standalone Tracepoint OpenCode plugin at {}",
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
        let desired = render_opencode_plugin(binary_path);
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
                    display_name: "OpenCode".to_string(),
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
            display_name: "OpenCode".to_string(),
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
                display_name: "OpenCode".to_string(),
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
            display_name: "OpenCode".to_string(),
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
            "tool.execute.after",
            r#"{"sessionID":"oc-1","callID":"c-1","directory":"/tmp/tracepoint-test","type":"tool.execute.after","tool":"bash","args":{"command":"cargo test"},"error":"test failed"}"#,
        )
    }
}
