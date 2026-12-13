//! Provider capability declarations and support status classifications.

use serde::{Deserialize, Serialize};

/// Standardized support status values from Section 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SupportStatus {
    NativeStable,
    NativePreview,
    PluginApi,
    CliWrapper,
    GitFallback,
    Research,
    Unsupported,
}

impl SupportStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::NativeStable => "native-stable",
            Self::NativePreview => "native-preview",
            Self::PluginApi => "plugin-api",
            Self::CliWrapper => "cli-wrapper",
            Self::GitFallback => "git-fallback",
            Self::Research => "research",
            Self::Unsupported => "unsupported",
        }
    }

    pub fn is_installable(&self) -> bool {
        matches!(
            self,
            Self::NativeStable | Self::NativePreview | Self::PluginApi
        )
    }
}

/// Output protocol expected on stdout by a provider when a passive hook exits 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdoutContract {
    /// Emit zero bytes on stdout (prevents context injection in Claude/Codex/Continue/Kiro/Windsurf).
    Empty,
    /// Emit `{}\n` JSON on stdout (Gemini CLI, Cursor, Copilot CLI).
    EmptyJsonObject,
    /// Emit `{"decision":"allow"}\n` JSON on stdout (Google Antigravity).
    AllowJsonObject,
    /// Emit `{"cancel":false}\n` JSON on stdout (Cline executable hooks).
    ClineContinueJson,
}

impl StdoutContract {
    pub fn response_bytes(&self) -> &'static [u8] {
        match self {
            Self::Empty => b"",
            Self::EmptyJsonObject => b"{}\n",
            Self::AllowJsonObject => b"{\"decision\":\"allow\"}\n",
            Self::ClineContinueJson => b"{\"cancel\":false}\n",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventSupport {
    DirectlyObserved,
    Inferred,
    Unavailable,
}

impl EventSupport {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectlyObserved => "directly_observed",
            Self::Inferred => "inferred",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProviderCapabilities {
    pub provider_id: &'static str,
    pub display_name: &'static str,
    pub group: &'static str,
    pub surfaces: &'static [&'static str],
    pub integration_method: &'static str,
    pub status: SupportStatus,
    pub stdout_contract: StdoutContract,
    pub session_events: EventSupport,
    pub prompt_events: EventSupport,
    pub tool_events: EventSupport,
    pub failure_events: EventSupport,
    pub supported_events: &'static [&'static str],
    pub official_docs_url: &'static str,
    pub last_verified_date: &'static str,
    pub supported_os: &'static str,
    pub config_description: &'static str,
    pub manual_test_status: &'static str,
    pub limitations: &'static str,
}
