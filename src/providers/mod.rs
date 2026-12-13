//! Provider-agnostic integration architecture and adapter registry.
//!
//! Group A (Primary): Claude Code, OpenAI Codex CLI, Google Antigravity,
//! Gemini CLI, Cursor, Windsurf / Devin Local.
//! Group B (Native / Plugin): GitHub Copilot CLI, Kiro, OpenCode, Cline,
//! Continue CLI, Pi Coding Agent.

pub mod antigravity;
pub mod capabilities;
pub mod claude;
pub mod cline;
pub mod codex;
pub mod common;
pub mod continue_cli;
pub mod copilot;
pub mod cursor;
pub mod gemini;
pub mod kiro;
pub mod opencode;
pub mod pi;
pub mod registry;
pub mod setup;
pub mod traits;
pub mod windsurf;

use crate::database::models::ProviderKind;
use crate::ingestion::envelope::EventEnvelope;
use capabilities::StdoutContract;
use traits::ProviderAdapter;

/// Backward-compatible alias for `EventEnvelope`.
pub type NormalizedEvent = EventEnvelope;

impl ProviderKind {
    pub fn stdout_contract(&self) -> StdoutContract {
        match self {
            ProviderKind::Claude => claude::ClaudeCodeAdapter.capabilities().stdout_contract,
            ProviderKind::Gemini => gemini::GeminiCliAdapter.capabilities().stdout_contract,
        }
    }

    pub fn parse_hook_payload(
        &self,
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> anyhow::Result<EventEnvelope> {
        match self {
            ProviderKind::Claude => claude::parse_hook_payload(raw_json, event_hint, salt),
            ProviderKind::Gemini => gemini::parse_hook_payload(raw_json, event_hint, salt),
        }
    }
}
