//! Evidence-gated opportunity hypothesis generator.
//!
//! Converts qualifying recurring friction patterns into structured opportunity
//! hypotheses while enforcing:
//! - Minimum evidence thresholds (observations, distinct sessions, separate days)
//! - Cross-project confidence elevation
//! - Explicit disclaimer: "External market demand has not been validated."
//! - Respect for dismissed opportunities unless materially new evidence emerges.

use anyhow::Result;
use chrono::Utc;
use sha2::{Digest, Sha256};

use crate::config::{hex_encode, OpportunityThresholdConfig};
use crate::database::models::{
    ConfidenceLevel, OpportunityEvidence, OpportunityRecord, OpportunityStatus, PatternRecord,
};
use crate::database::Database;

pub const MARKET_DEMAND_NOTICE: &str = "External market demand has not been validated.";

/// Evaluates patterns against thresholds and upserts qualifying opportunity candidates.
pub fn evaluate_opportunities(
    db: &mut Database,
    patterns: &[PatternRecord],
    thresholds: &OpportunityThresholdConfig,
) -> Result<usize> {
    let now = Utc::now().to_rfc3339();
    let mut evaluated = 0usize;

    for pattern in patterns {
        if !qualifies_for_opportunity(pattern, thresholds) {
            continue;
        }

        let opp_id = opportunity_id_for_pattern(&pattern.fingerprint);
        let existing = db.get_opportunity(&opp_id)?;

        let (status, dismissed_count, created_at) = match existing {
            Some(prev) => {
                let prev_status =
                    OpportunityStatus::parse(&prev.status).unwrap_or(OpportunityStatus::Suggested);
                match prev_status {
                    OpportunityStatus::Dismissed => {
                        let base = prev
                            .dismissed_observation_count
                            .unwrap_or(prev.observation_count_at_eval);
                        if has_materially_new_evidence(
                            pattern,
                            base,
                            prev.session_count_at_eval,
                            prev.project_count_at_eval,
                            thresholds.dismissed_resurface_growth_ratio,
                        ) {
                            (OpportunityStatus::Suggested, None, prev.created_at)
                        } else {
                            // Keep dismissed without resurfacing.
                            (OpportunityStatus::Dismissed, Some(base), prev.created_at)
                        }
                    }
                    other => (other, None, prev.created_at),
                }
            }
            None => (OpportunityStatus::Suggested, None, now.clone()),
        };

        let confidence = opportunity_confidence(pattern);
        let (title, description, evidence) = build_opportunity_narrative(pattern);

        let record = OpportunityRecord {
            id: opp_id,
            title,
            description,
            related_pattern_ids: vec![pattern.id.clone()],
            supporting_evidence: evidence,
            observation_count_at_eval: pattern.observation_count,
            session_count_at_eval: pattern.distinct_sessions,
            project_count_at_eval: pattern.affected_project_count,
            confidence: confidence.as_str().to_string(),
            status: status.as_str().to_string(),
            dismissed_observation_count: dismissed_count,
            created_at,
            updated_at: now.clone(),
        };

        db.upsert_opportunity(&record)?;
        evaluated += 1;
    }

    Ok(evaluated)
}

/// Checks whether a pattern meets evidence thresholds for an opportunity hypothesis.
pub fn qualifies_for_opportunity(
    pattern: &PatternRecord,
    thresholds: &OpportunityThresholdConfig,
) -> bool {
    if pattern.is_noise {
        return false;
    }
    if pattern.observation_type == "api_turn_failure" {
        return false;
    }
    if pattern.observation_count < thresholds.min_observations
        || pattern.distinct_sessions < thresholds.min_sessions
        || pattern.distinct_days < thresholds.min_days
    {
        return false;
    }

    // Routine workflows only qualify if they recur across multiple projects;
    // explicit friction patterns qualify at threshold (with single-project flagged as lower scope).
    if pattern.observation_type == "recurring_workflow" && pattern.affected_project_count < 2 {
        return false;
    }

    true
}

fn has_materially_new_evidence(
    pattern: &PatternRecord,
    dismissed_obs_count: usize,
    prev_sessions: usize,
    prev_projects: usize,
    growth_ratio: f64,
) -> bool {
    let required_delta = ((dismissed_obs_count as f64) * growth_ratio).ceil() as usize;
    let obs_threshold = dismissed_obs_count + required_delta.max(3);
    let grew_observations = pattern.observation_count >= obs_threshold;
    let new_context =
        pattern.affected_project_count > prev_projects || pattern.distinct_sessions >= prev_sessions + 2;
    grew_observations && new_context
}

fn opportunity_confidence(pattern: &PatternRecord) -> ConfidenceLevel {
    let base = ConfidenceLevel::parse(&pattern.confidence);
    if pattern.affected_project_count >= 2 {
        match base {
            ConfidenceLevel::Low => ConfidenceLevel::Medium,
            ConfidenceLevel::Medium | ConfidenceLevel::High => ConfidenceLevel::High,
        }
    } else {
        match base {
            ConfidenceLevel::High => ConfidenceLevel::Medium,
            other => other,
        }
    }
}

fn opportunity_id_for_pattern(fingerprint: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:opportunity:v1:");
    hasher.update(fingerprint.as_bytes());
    format!("opp_{}", hex_encode(&hasher.finalize()[..6]))
}

fn build_opportunity_narrative(
    pattern: &PatternRecord,
) -> (String, String, OpportunityEvidence) {
    let human_cat = pattern.category.replace([':', '_'], " ");
    let (title, recurring_problem, why_worth_solving, what_remains_uncertain, why_not_worth_building) =
        match pattern.observation_type.as_str() {
            "repeated_failure" => (
                format!("Recurring failure in {}", human_cat),
                format!(
                    "Repeated tool or command failures in '{}' occurred across multiple sessions and days.",
                    pattern.category
                ),
                format!(
                    "Automating pre-flight checks, clearer diagnostics, or guardrails around '{}' could prevent repeated broken iterations.",
                    pattern.category
                ),
                "Raw command arguments, error stack traces, and root causes are intentionally not stored; it is unknown whether these failures share one common cause or several distinct bugs.".to_string(),
                "This may be a project-specific configuration defect, flaky local environment, or normal test-driven development cycle rather than a gap needing a standalone tool.".to_string(),
            ),
            "retry_loop" => (
                format!("Frequent retry loops on {}", human_cat),
                format!(
                    "Repeated post-failure retry attempts around '{}' were inferred within short session windows.",
                    pattern.category
                ),
                format!(
                    "Reducing trial-and-error cycles on '{}' with better deterministic validation or scaffolding could save recurring developer friction.",
                    pattern.category
                ),
                "Retry loops are inferred from timing and failure sequences; exact intent and whether retries were intentional iterative debugging remain unknown.".to_string(),
                "Iterative trial-and-error is often inherent to exploratory coding; existing linters or CLI flags might already solve the underlying issue.".to_string(),
            ),
            "repeated_correction" => (
                format!("Repeated correction cycles in {}", human_cat),
                format!(
                    "Repeated correction-signaled follow-up prompts around '{}' were observed across sessions.",
                    pattern.category
                ),
                format!(
                    "Structured templates, deterministic checks, or domain-specific project rules for '{}' may reduce repeated corrective prompting.",
                    pattern.category
                ),
                "Correction signals are inferred from closed-vocabulary prompt tags without retaining prompt text; the exact misunderstanding or constraint being corrected is unknown.".to_string(),
                "The friction could be resolved with a small local README/rules update or prompt habit change rather than building a reusable tool.".to_string(),
            ),
            "possible_workaround" => (
                format!("Recurring fallback workaround ({})", human_cat),
                format!(
                    "Tool failures followed by switching to a fallback tool category ('{}') recurred across sessions.",
                    pattern.category
                ),
                format!(
                    "Addressing why the primary tool path fails before falling back ('{}') could streamline an awkward multi-step workaround.",
                    pattern.category
                ),
                "Workarounds are inferred from tool-switching sequences; it is unverified whether the second tool directly replaced the failed action.".to_string(),
                "Provider tool behavior changes frequently, and the fallback pattern may disappear with an upstream CLI update.".to_string(),
            ),
            _ => (
                format!("Cross-project recurring workflow: {}", human_cat),
                format!(
                    "The workflow '{}' recurred repeatedly across {} distinct projects.",
                    pattern.category, pattern.affected_project_count
                ),
                format!(
                    "A lightweight reusable template, script, or CLI helper for '{}' could reduce repetitive setup across projects.",
                    pattern.category
                ),
                "Because raw inputs are not stored, it is unknown how much of this recurring workflow is genuinely boilerplate versus unique domain work.".to_string(),
                "A personal recurring workflow is not proof of broader need, and existing ecosystem tools may already cover it well.".to_string(),
            ),
        };

    let scope_note = if pattern.affected_project_count >= 2 {
        format!(
            "Observed across {} projects (classified as '{}').",
            pattern.affected_project_count, pattern.scope_classification
        )
    } else {
        format!(
            "Observed in {} project so far (classified as '{}'; cross-project recurrence not yet established).",
            pattern.affected_project_count, pattern.scope_classification
        )
    };

    let description = format!("{} {}", recurring_problem, scope_note);
    let supporting_evidence = OpportunityEvidence {
        recurring_problem,
        observation_count: pattern.observation_count,
        session_count: pattern.distinct_sessions,
        day_count: pattern.distinct_days,
        project_count: pattern.affected_project_count,
        supporting_evidence: format!(
            "{} Pattern ID: {} (basis: {}).",
            pattern.evidence_summary, pattern.id, pattern.basis
        ),
        why_worth_solving,
        what_remains_uncertain,
        why_not_worth_building,
        market_demand_notice: MARKET_DEMAND_NOTICE.to_string(),
    };

    (title, description, supporting_evidence)
}
