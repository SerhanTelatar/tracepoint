//! Canonical internal event envelope (schema v2).
//!
//! All provider adapters map provider-specific payloads into `EventEnvelope`,
//! retaining provider attribution, host/runtime separation, and explicit
//! uncertainty while guaranteeing zero raw prompt/response/tool I/O storage.

use serde_json::{Map, Value};

use crate::database::models::{CanonicalToolCategory, EventOutcome, NormalizedEventType};

pub const CANONICAL_ENVELOPE_VERSION: u32 = 2;

/// Versioned, provider-agnostic internal event envelope.
#[derive(Debug, Clone)]
pub struct EventEnvelope {
    pub schema_version: u32,
    pub provider_id: String,
    pub provider_surface: String,
    pub runtime_provider: String,
    pub host_application: Option<String>,
    pub execution_surface: String,
    pub provider_version: Option<String>,
    pub provider_session_id: String,
    pub provider_turn_id: Option<String>,
    pub provider_event_id: Option<String>,
    pub event_type: String,
    pub normalized_event_type: NormalizedEventType,
    pub timestamp: String,
    pub project_id: String,
    pub tool_category: Option<CanonicalToolCategory>,
    pub outcome: EventOutcome,
    /// Populated ONLY when the provider directly supplies a measured duration.
    /// Never manufactured from missing timestamps.
    pub duration_ms: Option<u64>,
    pub session_ended: bool,
    pub session_end_reason: Option<String>,
    pub session_metadata: Map<String, Value>,
    pub metadata: Map<String, Value>,
    pub dedup_key: Option<String>,
    pub discriminator: String,
}

impl EventEnvelope {
    /// Applies explicit host/runtime context override (e.g., Codex invoked inside Zed).
    pub fn with_host_context(
        mut self,
        host_application: Option<String>,
        execution_surface: Option<String>,
    ) -> Self {
        if let Some(host) = host_application.filter(|h| !h.trim().is_empty()) {
            self.host_application = Some(sanitize_host_label(&host));
            if execution_surface.is_none() && self.execution_surface == "local_cli" {
                self.execution_surface = "external_agent".to_string();
            }
        }
        if let Some(surface) = execution_surface.filter(|s| !s.trim().is_empty()) {
            self.execution_surface = sanitize_host_label(&surface);
        }
        self
    }

    /// Detects host environment conservatively from well-known terminal/IDE env vars
    /// when no explicit `--host` was provided.
    pub fn detect_ambient_host(mut self) -> Self {
        if self.host_application.is_some() {
            return self;
        }
        let detected = if std::env::var_os("ZED_TERM").is_some() {
            Some("zed")
        } else if std::env::var_os("VSCODE_IPC_HOOK_CLI").is_some()
            || std::env::var("TERM_PROGRAM")
                .map(|v| v.eq_ignore_ascii_case("vscode"))
                .unwrap_or(false)
        {
            Some("vscode")
        } else if std::env::var("TERM_PROGRAM")
            .map(|v| v.to_ascii_lowercase().contains("cursor"))
            .unwrap_or(false)
        {
            Some("cursor")
        } else if std::env::var_os("JETBRAINS_IDE").is_some()
            || std::env::var("TERMINAL_EMULATOR")
                .map(|v| v.to_ascii_lowercase().contains("jetbrains"))
                .unwrap_or(false)
        {
            Some("jetbrains")
        } else {
            None
        };

        if let Some(host) = detected {
            // Do not mark a tool as embedded inside itself.
            if host != self.provider_id && !self.provider_id.starts_with(host) {
                self.host_application = Some(host.to_string());
                if self.execution_surface == "local_cli" {
                    self.execution_surface = "ide_terminal".to_string();
                }
            }
        }
        self
    }
}

fn sanitize_host_label(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}
