//! Provider registry managing all implemented adapters (Group A & B) and
//! transparently listing researched / unsupported ecosystem tools (Group C & Cloud).

use crate::providers::antigravity::AntigravityAdapter;
use crate::providers::capabilities::SupportStatus;
use crate::providers::claude::ClaudeCodeAdapter;
use crate::providers::cline::ClineAdapter;
use crate::providers::codex::CodexAdapter;
use crate::providers::continue_cli::ContinueCliAdapter;
use crate::providers::copilot::CopilotCliAdapter;
use crate::providers::cursor::CursorAdapter;
use crate::providers::gemini::GeminiCliAdapter;
use crate::providers::kiro::KiroAdapter;
use crate::providers::opencode::OpenCodeAdapter;
use crate::providers::pi::PiAdapter;
use crate::providers::traits::ProviderAdapter;
use crate::providers::windsurf::WindsurfDevinAdapter;

/// Inventory record for researched or unsupported providers (never presented as integrated).
#[derive(Debug, Clone)]
pub struct ResearchProviderInfo {
    pub id: &'static str,
    pub display_name: &'static str,
    pub surface: &'static str,
    pub status: SupportStatus,
    pub reason: &'static str,
}

pub struct ProviderRegistry {
    adapters: Vec<Box<dyn ProviderAdapter>>,
}

impl Default for ProviderRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ProviderRegistry {
    pub fn new() -> Self {
        let adapters: Vec<Box<dyn ProviderAdapter>> = vec![
            // Group A — Primary integrations
            Box::new(ClaudeCodeAdapter),
            Box::new(CodexAdapter),
            Box::new(AntigravityAdapter),
            Box::new(GeminiCliAdapter),
            Box::new(CursorAdapter),
            Box::new(WindsurfDevinAdapter),
            // Group B — Additional native / plugin integrations
            Box::new(CopilotCliAdapter),
            Box::new(KiroAdapter),
            Box::new(OpenCodeAdapter),
            Box::new(ClineAdapter),
            Box::new(ContinueCliAdapter),
            Box::new(PiAdapter),
        ];
        Self { adapters }
    }

    pub fn all(&self) -> &[Box<dyn ProviderAdapter>] {
        &self.adapters
    }

    /// Resolves an adapter by canonical ID or alias (case-insensitive).
    pub fn find(&self, name: &str) -> Option<&dyn ProviderAdapter> {
        let needle = name.trim().to_ascii_lowercase();
        for adapter in &self.adapters {
            if adapter.id() == needle || adapter.aliases().iter().any(|a| *a == needle) {
                return Some(adapter.as_ref());
            }
        }
        None
    }

    /// Lists all canonical provider IDs supported for installation.
    pub fn canonical_ids(&self) -> Vec<&'static str> {
        self.adapters.iter().map(|a| a.id()).collect()
    }

    /// Read-only inventory of Group C & Cloud agents evaluated as research / unsupported.
    pub fn research_and_unsupported(&self) -> &'static [ResearchProviderInfo] {
        &[
            ResearchProviderInfo {
                id: "aider",
                display_name: "Aider",
                surface: "CLI",
                status: SupportStatus::GitFallback,
                reason: "No general lifecycle/tool hook API (only lint/test command hooks); CLI wrapper or Git metadata fallback only.",
            },
            ResearchProviderInfo {
                id: "jetbrains-junie",
                display_name: "JetBrains Junie",
                surface: "IDE / CLI",
                status: SupportStatus::Research,
                reason: "Junie CLI config hooks and Claude-compatible plugin manifests exist; requires direct schema verification.",
            },
            ResearchProviderInfo {
                id: "zed-acp",
                display_name: "Zed Native Agent / ACP",
                surface: "Editor / ACP host",
                status: SupportStatus::Research,
                reason: "Host application running external agents over ACP; prefer observing the underlying runtime (e.g. Codex/Claude) to avoid duplicates.",
            },
            ResearchProviderInfo {
                id: "amazon-q",
                display_name: "Amazon Q Developer CLI",
                surface: "CLI",
                status: SupportStatus::Research,
                reason: "Native agent hooks (`agentSpawn`, `preToolUse`, `postToolUse`) exist; overlaps with Kiro CLI evolution.",
            },
            ResearchProviderInfo {
                id: "sourcegraph-amp",
                display_name: "Sourcegraph Amp",
                surface: "CLI / IDE",
                status: SupportStatus::Unsupported,
                reason: "Settings JSON covers permissions and MCP servers without a documented local lifecycle hook protocol.",
            },
            ResearchProviderInfo {
                id: "openhands",
                display_name: "OpenHands",
                surface: "Local CLI / repo",
                status: SupportStatus::Research,
                reason: "Claude-compatible `.openhands/hooks.json` exists; pending dedicated schema verification.",
            },
            ResearchProviderInfo {
                id: "goose",
                display_name: "Block Goose",
                surface: "CLI / Desktop",
                status: SupportStatus::Research,
                reason: "Plugin/extension hook files (`PreToolUse`) exist; pending full lifecycle coverage verification.",
            },
            ResearchProviderInfo {
                id: "qwen-code",
                display_name: "Qwen Code",
                surface: "CLI",
                status: SupportStatus::Research,
                reason: "JSON settings hooks (`~/.qwen/settings.json`) require folder trust verification.",
            },
            ResearchProviderInfo {
                id: "codex-cloud",
                display_name: "OpenAI Codex (Cloud)",
                surface: "Remote cloud sessions",
                status: SupportStatus::Unsupported,
                reason: "Remote hosted runtime cannot invoke local binaries; Tracepoint does not scrape or poll cloud accounts.",
            },
            ResearchProviderInfo {
                id: "devin-cloud",
                display_name: "Devin Cloud",
                surface: "Remote cloud agent",
                status: SupportStatus::Unsupported,
                reason: "Remote hosted agent without local hook delivery; requires future opt-in sanitized event export.",
            },
            ResearchProviderInfo {
                id: "copilot-cloud",
                display_name: "GitHub Copilot Coding Agent (Cloud)",
                surface: "Remote GitHub Actions / Cloud",
                status: SupportStatus::Unsupported,
                reason: "Executes remotely outside developer workstation; separate from local Copilot CLI.",
            },
            ResearchProviderInfo {
                id: "cursor-cloud",
                display_name: "Cursor Cloud Agent",
                surface: "Remote background agent",
                status: SupportStatus::Unsupported,
                reason: "Remote execution environment cannot safely invoke local Tracepoint binary directly.",
            },
        ]
    }
}
