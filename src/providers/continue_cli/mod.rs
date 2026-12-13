//! Continue CLI (`cn`) native hook adapter.
//!
//! Verified against https://docs.continue.dev/cli/quickstart and Continue CLI
//! hook documentation (`~/.continue/settings.json`).
//!
//! Scope: Continue CLI (`cn`) ONLY. The Continue IDE extension does not expose
//! the same CLI hook system and is explicitly listed separately in the matrix.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::ingestion::envelope::EventEnvelope;
use crate::providers::capabilities::{
    EventSupport, ProviderCapabilities, StdoutContract, SupportStatus,
};
use crate::providers::claude;
use crate::providers::common::{
    binary_in_path, inspect_matcher_hooks_json, install_matcher_hooks_json,
    uninstall_matcher_hooks_json,
};
use crate::providers::traits::{
    DetectionResult, InstallPlan, ProviderAdapter, ProviderInstallStatus, SetupReport,
};

pub const PROVIDER_ID: &str = "continue";

pub const SUPPORTED_EVENTS: &[&str] = &[
    "SessionStart",
    "SessionEnd",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
];

const MATCHER_EVENTS: &[&str] = &["PreToolUse", "PostToolUse"];

pub struct ContinueCliAdapter;

impl ContinueCliAdapter {
    pub fn parse_hook_payload(
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope> {
        // Continue CLI uses the Claude Code-compatible hook payload schema;
        // re-attribute provider/runtime/session identity cleanly to `continue`.
        let mut env = claude::parse_hook_payload(raw_json, event_hint, salt)?;
        env.provider_id = PROVIDER_ID.to_string();
        env.runtime_provider = PROVIDER_ID.to_string();
        env.provider_surface = "cli".to_string();
        env.execution_surface = "local_cli".to_string();
        // Re-hash session ID under `continue` namespace so sessions remain distinct.
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_json) {
            let raw_sid = val.get("session_id").and_then(|v| v.as_str());
            env.provider_session_id =
                crate::privacy::hash_session_id(PROVIDER_ID, raw_sid, salt);
        }
        env.dedup_key = crate::ingestion::deduplication::compute_exact_dedup_key(&env);
        Ok(env)
    }
}

impl ProviderAdapter for ContinueCliAdapter {
    fn id(&self) -> &'static str {
        PROVIDER_ID
    }

    fn aliases(&self) -> &'static [&'static str] {
        &["continue-cli", "cn"]
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            provider_id: PROVIDER_ID,
            display_name: "Continue CLI",
            group: "B",
            surfaces: &["cli"],
            integration_method: "Native hooks (~/.continue/settings.json)",
            status: SupportStatus::NativePreview,
            stdout_contract: StdoutContract::Empty,
            session_events: EventSupport::DirectlyObserved,
            prompt_events: EventSupport::DirectlyObserved,
            tool_events: EventSupport::DirectlyObserved,
            failure_events: EventSupport::Inferred,
            supported_events: SUPPORTED_EVENTS,
            official_docs_url: "https://docs.continue.dev/cli/quickstart",
            last_verified_date: "2026-12-13",
            supported_os: "macOS, Linux, Windows",
            config_description: "~/.continue/settings.json (hooks object; CLI surface only)",
            manual_test_status: "Synthetic verified; live Continue CLI not manually verified in CI",
            limitations: "Covers Continue CLI (`cn`) only; Continue IDE extension does not automatically share CLI hooks. Deduplication protects against double-firing if Continue also loads ~/.claude/settings.json.",
        }
    }

    fn detect(&self) -> DetectionResult {
        let bin = binary_in_path("cn");
        let cfg = self.default_config_path().ok();
        let dir_exists = cfg
            .as_ref()
            .and_then(|p| p.parent())
            .is_some_and(Path::exists);
        let detected = bin.is_some() || dir_exists;
        let evidence = match (bin, dir_exists) {
            (Some(b), _) => format!("Found binary {}", b.display()),
            (None, true) => "Found ~/.continue configuration directory".to_string(),
            (None, false) => "Not detected (no `cn` binary or ~/.continue directory)".to_string(),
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
        Ok(home.join(".continue").join("settings.json"))
    }

    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus {
        inspect_matcher_hooks_json(PROVIDER_ID, "Continue CLI", config_path, SUPPORTED_EVENTS)
    }

    fn plan_install(&self, config_path: &Path, _binary_path: &Path) -> Result<InstallPlan> {
        let status = self.inspect_status(config_path);
        Ok(InstallPlan {
            provider_id: PROVIDER_ID.to_string(),
            display_name: "Continue CLI".to_string(),
            target_path: config_path.to_path_buf(),
            action_summary: format!(
                "Add Tracepoint CLI hooks to {} (Continue CLI only; IDE extension unaffected)",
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
        install_matcher_hooks_json(
            paths,
            PROVIDER_ID,
            "Continue CLI",
            config_path,
            binary_path,
            SUPPORTED_EVENTS,
            MATCHER_EVENTS,
            dry_run,
            vec![
                "Continue CLI (`cn`) also reads ~/.claude/settings.json in some configurations; Tracepoint cross-surface deduplication guards against duplicate events."
                    .to_string(),
            ],
        )
    }

    fn uninstall(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport> {
        uninstall_matcher_hooks_json(paths, PROVIDER_ID, "Continue CLI", config_path, dry_run)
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
            r#"{"session_id":"cn-1","cwd":"/tmp/tracepoint-test","hook_event_name":"PostToolUse","tool_name":"bash","tool_use_id":"cn_tu_1","tool_input":{"command":"cargo check"}}"#,
        )
    }
}
