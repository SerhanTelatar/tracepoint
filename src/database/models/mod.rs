//! Domain models persisted in SQLite (schema v1 + v2 multi-provider extensions).

use crate::analysis::mining::{Run, WorkflowEvidence};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Legacy enum preserved for backward compatibility with existing callers/tests.
/// New code should use canonical provider ID strings via `providers::registry`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Claude,
    Gemini,
}

impl ProviderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProviderKind::Claude => "claude",
            ProviderKind::Gemini => "gemini",
        }
    }

    pub fn canonical_id(&self) -> &'static str {
        match self {
            ProviderKind::Claude => "claude-code",
            ProviderKind::Gemini => "gemini-cli",
        }
    }

    pub fn display_name(&self) -> &'static str {
        match self {
            ProviderKind::Claude => "Claude Code",
            ProviderKind::Gemini => "Gemini CLI",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claude_code" => Some(Self::Claude),
            "gemini" | "gemini-cli" | "gemini_cli" => Some(Self::Gemini),
            _ => None,
        }
    }
}

/// Canonical, provider-agnostic tool categories (Section 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CanonicalToolCategory {
    FileRead,
    FileWrite,
    ShellExecution,
    TestExecution,
    BuildExecution,
    Search,
    BrowserInteraction,
    GitOperation,
    McpExecution,
    SubagentDelegation,
    Planning,
    ModelRequest,
    Other,
}

impl CanonicalToolCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::FileRead => "file_read",
            Self::FileWrite => "file_write",
            Self::ShellExecution => "shell_execution",
            Self::TestExecution => "test_execution",
            Self::BuildExecution => "build_execution",
            Self::Search => "search",
            Self::BrowserInteraction => "browser_interaction",
            Self::GitOperation => "git_operation",
            Self::McpExecution => "mcp_execution",
            Self::SubagentDelegation => "subagent_delegation",
            Self::Planning => "planning",
            Self::ModelRequest => "model_request",
            Self::Other => "other",
        }
    }

    /// Normalizes both v1 tool category strings and v2 canonical categories.
    pub fn normalize_legacy(raw: &str) -> &'static str {
        match raw {
            "file_read" => "file_read",
            "file_write" => "file_write",
            "shell_command" | "shell_execution" => "shell_execution",
            "test_execution" => "test_execution",
            "build_execution" => "build_execution",
            "search" => "search",
            "web_fetch" | "browser_interaction" => "browser_interaction",
            "git_operation" => "git_operation",
            "mcp_tool" | "mcp_execution" => "mcp_execution",
            "agent_subtask" | "subagent_delegation" => "subagent_delegation",
            "planning" => "planning",
            "model_request" => "model_request",
            _ => "other",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NormalizedEventType {
    SessionStart,
    SessionEnd,
    PromptSubmitted,
    ToolStarted,
    ToolSucceeded,
    ToolFailed,
    TurnCompleted,
    TurnFailed,
}

impl NormalizedEventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SessionStart => "session_start",
            Self::SessionEnd => "session_end",
            Self::PromptSubmitted => "prompt_submitted",
            Self::ToolStarted => "tool_started",
            Self::ToolSucceeded => "tool_succeeded",
            Self::ToolFailed => "tool_failed",
            Self::TurnCompleted => "turn_completed",
            Self::TurnFailed => "turn_failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "session_start" => Some(Self::SessionStart),
            "session_end" => Some(Self::SessionEnd),
            "prompt_submitted" => Some(Self::PromptSubmitted),
            "tool_started" => Some(Self::ToolStarted),
            "tool_succeeded" => Some(Self::ToolSucceeded),
            "tool_failed" => Some(Self::ToolFailed),
            "turn_completed" => Some(Self::TurnCompleted),
            "turn_failed" => Some(Self::TurnFailed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventStatus {
    Success,
    Failure,
    Interrupted,
    Unknown,
}

impl EventStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Failure => "failure",
            Self::Interrupted => "interrupted",
            Self::Unknown => "unknown",
        }
    }
}

pub type EventOutcome = EventStatus;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObservationBasis {
    DirectlyObserved,
    Inferred,
}

impl ObservationBasis {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::DirectlyObserved => "directly_observed",
            Self::Inferred => "inferred",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "directly_observed" => Self::DirectlyObserved,
            _ => Self::Inferred,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl ConfidenceLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s {
            "high" => Self::High,
            "medium" => Self::Medium,
            _ => Self::Low,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpportunityStatus {
    Suggested,
    Dismissed,
    Investigating,
    Confirmed,
    /// A skill for it is in use; `tracepoint impact` measures the effect.
    Adopted,
}

impl OpportunityStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Suggested => "suggested",
            Self::Dismissed => "dismissed",
            Self::Investigating => "investigating",
            Self::Confirmed => "confirmed",
            Self::Adopted => "adopted",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "suggested" => Some(Self::Suggested),
            "dismissed" => Some(Self::Dismissed),
            "investigating" => Some(Self::Investigating),
            "confirmed" => Some(Self::Confirmed),
            "adopted" => Some(Self::Adopted),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub provider: String,
    pub project_id: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub end_reason: Option<String>,
    pub metadata_json: String,
    #[serde(default = "default_surface")]
    pub provider_surface: String,
    #[serde(default)]
    pub runtime_provider: Option<String>,
    #[serde(default)]
    pub host_application: Option<String>,
    #[serde(default = "default_exec_surface")]
    pub execution_surface: String,
    #[serde(default)]
    pub provider_version: Option<String>,
}

impl SessionRecord {
    pub fn minimal(
        id: String,
        provider: String,
        project_id: String,
        started_at: String,
        ended_at: Option<String>,
        end_reason: Option<String>,
        metadata_json: String,
    ) -> Self {
        Self {
            runtime_provider: Some(provider.clone()),
            id,
            provider,
            project_id,
            started_at,
            ended_at,
            end_reason,
            metadata_json,
            provider_surface: default_surface(),
            host_application: None,
            execution_surface: default_exec_surface(),
            provider_version: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EventRecord {
    pub id: String,
    pub session_id: String,
    pub provider: String,
    pub event_type: String,
    pub timestamp: String,
    pub tool_category: Option<String>,
    pub status: Option<String>,
    pub metadata_json: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_surface")]
    pub provider_surface: String,
    #[serde(default)]
    pub runtime_provider: Option<String>,
    #[serde(default)]
    pub host_application: Option<String>,
    #[serde(default = "default_exec_surface")]
    pub execution_surface: String,
    #[serde(default)]
    pub provider_event_type: Option<String>,
    #[serde(default)]
    pub provider_turn_id: Option<String>,
    #[serde(default)]
    pub outcome: Option<String>,
    #[serde(default)]
    pub duration_ms: Option<u64>,
    #[serde(default)]
    pub dedup_key: Option<String>,
}

impl EventRecord {
    pub fn minimal(
        id: String,
        session_id: String,
        provider: String,
        event_type: String,
        timestamp: String,
        tool_category: Option<String>,
        status: Option<String>,
        metadata_json: String,
    ) -> Self {
        Self {
            runtime_provider: Some(provider.clone()),
            outcome: status.clone(),
            id,
            session_id,
            provider,
            event_type,
            timestamp,
            tool_category,
            status,
            metadata_json,
            schema_version: 2,
            provider_surface: default_surface(),
            host_application: None,
            execution_surface: default_exec_surface(),
            provider_event_type: None,
            provider_turn_id: None,
            duration_ms: None,
            dedup_key: None,
        }
    }
}

fn default_surface() -> String {
    "cli".to_string()
}

fn default_exec_surface() -> String {
    "local_cli".to_string()
}

fn default_schema_version() -> u32 {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObservationRecord {
    pub id: String,
    pub observation_type: String,
    pub category: String,
    pub fingerprint: String,
    pub session_id: String,
    pub project_id: String,
    pub provider: String,
    pub timestamp: String,
    pub evidence_strength: f64,
    pub basis: String,
    pub supporting_event_ids: Vec<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatternRecord {
    pub id: String,
    pub fingerprint: String,
    pub observation_type: String,
    pub category: String,
    pub scope_classification: String,
    pub first_observed: String,
    pub last_observed: String,
    pub observation_count: usize,
    pub distinct_sessions: usize,
    pub distinct_days: usize,
    pub affected_projects: Vec<String>,
    pub affected_project_count: usize,
    pub providers: Vec<String>,
    #[serde(default)]
    pub provider_counts: BTreeMap<String, usize>,
    pub evidence_summary: String,
    pub confidence: String,
    pub basis: String,
    pub is_noise: bool,
    pub noise_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpportunityEvidence {
    pub recurring_problem: String,
    pub observation_count: usize,
    pub session_count: usize,
    pub day_count: usize,
    pub project_count: usize,
    pub supporting_evidence: String,
    pub why_worth_solving: String,
    pub what_remains_uncertain: String,
    pub why_not_worth_building: String,
    pub market_demand_notice: String,
    #[serde(default)]
    pub recommended_tool_kind: String,
    #[serde(default)]
    pub recommended_tool_proposal: String,
    #[serde(default)]
    pub personal_workflow_benefit: String,
    #[serde(default)]
    pub product_potential: String,
    /// Present when the opportunity rests on an observed action sequence.
    #[serde(default)]
    pub workflow: Option<WorkflowEvidence>,
}

/// A workflow the developer chose to change, with its runs up to that moment.
#[derive(Debug, Clone)]
pub struct AdoptionRecord {
    pub opportunity_id: String,
    pub skill_name: String,
    pub actions: Vec<String>,
    pub baseline: Vec<Run>,
    pub adopted_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpportunityRecord {
    pub id: String,
    pub title: String,
    pub description: String,
    pub related_pattern_ids: Vec<String>,
    pub supporting_evidence: OpportunityEvidence,
    pub observation_count_at_eval: usize,
    pub session_count_at_eval: usize,
    pub project_count_at_eval: usize,
    pub confidence: String,
    pub status: String,
    pub dismissed_observation_count: Option<usize>,
    pub created_at: String,
    pub updated_at: String,
}
