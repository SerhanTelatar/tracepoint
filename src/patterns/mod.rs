//! Recurring pattern aggregation, cross-provider attribution, scope
//! classification, and noise filtering.

use chrono::DateTime;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use crate::analysis::{is_opaque_target, retry_loop_fingerprint};
use crate::config::{hex_encode, OpportunityThresholdConfig};
use crate::database::models::{ConfidenceLevel, ObservationRecord, PatternRecord};

/// Routine workflow categories that represent ordinary development activity when
/// no failure or workaround evidence is attached.
const ROUTINE_WORKFLOW_CATEGORIES: &[&str] = &[
    "task:general_exploration",
    "task:implementation",
    "task:documentation",
    "command:file_inspect",
    "command:shell_other",
];

/// Above this share of observations in one project, a pattern describes that
/// project; a stray hit elsewhere does not make it a general problem.
const MAX_PROJECT_SHARE: f64 = 0.8;

/// Aggregates observations by fingerprint across sessions, days, projects, and providers.
pub fn aggregate_patterns(
    observations: &[ObservationRecord],
    thresholds: &OpportunityThresholdConfig,
) -> Vec<PatternRecord> {
    let mut groups: BTreeMap<&str, Vec<&ObservationRecord>> = BTreeMap::new();
    for obs in observations {
        groups.entry(obs.fingerprint.as_str()).or_default().push(obs);
    }

    let mut patterns = Vec::new();

    for (fingerprint, items) in groups {
        let Some(first_item) = items.first() else {
            continue;
        };

        let mut first_observed = first_item.timestamp.clone();
        let mut last_observed = first_item.timestamp.clone();
        let mut sessions = BTreeSet::new();
        let mut days = BTreeSet::new();
        let mut project_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut provider_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut directly_observed_count = 0usize;

        for item in &items {
            if item.timestamp < first_observed {
                first_observed = item.timestamp.clone();
            }
            if item.timestamp > last_observed {
                last_observed = item.timestamp.clone();
            }
            sessions.insert(item.session_id.as_str());
            if let Some(day) = extract_utc_day(&item.timestamp) {
                days.insert(day);
            }
            if item.project_id != "proj_unknown" {
                *project_counts.entry(item.project_id.clone()).or_default() += 1;
            }
            *provider_counts.entry(item.provider.clone()).or_default() += 1;
            if item.basis == "directly_observed" {
                directly_observed_count += 1;
            }
        }

        let obs_count = items.len();
        let distinct_sessions = sessions.len();
        let distinct_days = days.len().max(1);
        let largest_project_share = project_counts.values().copied().max().unwrap_or(0) as f64
            / project_counts.values().sum::<usize>().max(1) as f64;
        let affected_projects: Vec<String> = project_counts.into_keys().collect();
        let affected_project_count = affected_projects.len();
        let provider_list: Vec<String> = provider_counts.keys().cloned().collect();
        let distinct_providers = provider_list.len();

        let basis = if directly_observed_count * 2 >= obs_count {
            "directly_observed"
        } else {
            "inferred"
        };

        let (is_noise, noise_reason) = classify_noise(
            &first_item.observation_type,
            &first_item.category,
            fingerprint,
            obs_count,
            distinct_sessions,
            distinct_days,
            distinct_providers,
        );

        let scope_classification = classify_scope(
            &first_item.observation_type,
            obs_count,
            distinct_sessions,
            distinct_days,
            affected_project_count,
            largest_project_share,
            distinct_providers,
            thresholds,
        );

        let confidence = compute_confidence(
            obs_count,
            distinct_sessions,
            distinct_days,
            affected_project_count,
            distinct_providers,
            basis,
        );

        let basis_label = if basis == "directly_observed" {
            "Directly observed"
        } else {
            "Inferred"
        };

        let provider_breakdown = provider_counts
            .iter()
            .map(|(p, c)| format!("{}: {}", p, c))
            .collect::<Vec<_>>()
            .join(", ");

        let evidence_summary = format!(
            "{} {} time(s) across {} session(s), {} day(s), {} project(s), and {} provider(s) [{}].",
            basis_label,
            obs_count,
            distinct_sessions,
            distinct_days,
            affected_project_count,
            distinct_providers,
            provider_breakdown
        );

        let id = pattern_id_from_fingerprint(fingerprint);

        patterns.push(PatternRecord {
            id,
            fingerprint: fingerprint.to_string(),
            observation_type: first_item.observation_type.clone(),
            category: first_item.category.clone(),
            scope_classification: scope_classification.to_string(),
            first_observed,
            last_observed,
            observation_count: obs_count,
            distinct_sessions,
            distinct_days,
            affected_projects,
            affected_project_count,
            providers: provider_list,
            provider_counts,
            evidence_summary,
            confidence: confidence.as_str().to_string(),
            basis: basis.to_string(),
            is_noise,
            noise_reason,
        });
    }

    patterns.sort_by(|a, b| {
        b.observation_count
            .cmp(&a.observation_count)
            .then_with(|| b.providers.len().cmp(&a.providers.len()))
            .then_with(|| b.distinct_sessions.cmp(&a.distinct_sessions))
            .then_with(|| b.last_observed.cmp(&a.last_observed))
    });

    patterns
}

fn pattern_id_from_fingerprint(fingerprint: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:pattern:v1:");
    hasher.update(fingerprint.as_bytes());
    format!("pat_{}", hex_encode(&hasher.finalize()[..6]))
}

fn extract_utc_day(ts: &str) -> Option<String> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
        return Some(dt.format("%Y-%m-%d").to_string());
    }
    if ts.len() >= 10 {
        Some(ts[..10].to_string())
    } else {
        None
    }
}

fn classify_noise(
    obs_type: &str,
    category: &str,
    fingerprint: &str,
    obs_count: usize,
    distinct_sessions: usize,
    distinct_days: usize,
    distinct_providers: usize,
) -> (bool, Option<String>) {
    if obs_type == "retry_loop" && fingerprint != retry_loop_fingerprint(category) {
        return (
            true,
            Some("Recorded by an earlier rule that also counted unrelated commands as retries.".to_string()),
        );
    }
    if matches!(obs_type, "repeated_failure" | "retry_loop") && is_opaque_target(category) {
        return (
            true,
            Some("Unidentified commands grouped together; the failures need not share a cause.".to_string()),
        );
    }
    if obs_count <= 1 && distinct_sessions <= 1 {
        return (
            true,
            Some("Isolated single-session incident; insufficient evidence of recurrence.".to_string()),
        );
    }
    if obs_type == "recurring_workflow" && ROUTINE_WORKFLOW_CATEGORIES.contains(&category) {
        return (
            true,
            Some("Normal everyday development activity without attached friction evidence.".to_string()),
        );
    }
    if distinct_days == 1 && distinct_sessions <= 2 && obs_count < 4 && distinct_providers < 2 {
        return (
            true,
            Some("Single-day burst across at most two sessions; likely temporary task-local noise.".to_string()),
        );
    }
    (false, None)
}

/// Strictly distinguishes personal workflows, project-specific technical problems,
/// reusable tool candidates, and market opportunity hypotheses.
#[allow(clippy::too_many_arguments)]
fn classify_scope(
    obs_type: &str,
    obs_count: usize,
    distinct_sessions: usize,
    distinct_days: usize,
    project_count: usize,
    largest_project_share: f64,
    provider_count: usize,
    thresholds: &OpportunityThresholdConfig,
) -> &'static str {
    let is_actionable = matches!(
        obs_type,
        "repeated_failure"
            | "retry_loop"
            | "repeated_correction"
            | "possible_workaround"
            | "recurring_task_intent"
            | "workflow_sequence"
            | "repeated_style_instruction"
            | "edit_thrash_loop"
            | "action_workflow"
            | "first_attempt_failure"
    );
    let meets_thresholds = obs_count >= thresholds.min_observations
        && distinct_sessions >= thresholds.min_sessions
        && distinct_days >= thresholds.min_days;

    if obs_type == "api_turn_failure" {
        return "project_specific_issue";
    }
    if obs_type == "repeated_style_instruction" {
        return "personal_workflow";
    }

    if is_actionable {
        if meets_thresholds && project_count >= 2 && largest_project_share <= MAX_PROJECT_SHARE {
            "market_opportunity_hypothesis"
        } else if (project_count >= 2 || provider_count >= 2) && distinct_sessions >= 2 {
            "reusable_tool_candidate"
        } else if matches!(obs_type, "recurring_task_intent" | "workflow_sequence" | "action_workflow") {
            "personal_workflow"
        } else {
            "project_specific_issue"
        }
    } else if project_count >= 2 && distinct_sessions >= thresholds.min_sessions {
        "reusable_tool_candidate"
    } else {
        "personal_workflow"
    }
}

fn compute_confidence(
    obs_count: usize,
    distinct_sessions: usize,
    distinct_days: usize,
    project_count: usize,
    provider_count: usize,
    basis: &str,
) -> ConfidenceLevel {
    let mut score = 0usize;
    if obs_count >= 5 {
        score += 2;
    } else if obs_count >= 3 {
        score += 1;
    }
    if distinct_sessions >= 4 {
        score += 2;
    } else if distinct_sessions >= 2 {
        score += 1;
    }
    if distinct_days >= 3 {
        score += 2;
    } else if distinct_days >= 2 {
        score += 1;
    }
    if project_count >= 2 {
        score += 2;
    }
    if provider_count >= 2 {
        score += 1;
    }
    if basis == "directly_observed" {
        score += 1;
    }

    match score {
        7.. => ConfidenceLevel::High,
        4..=6 => ConfidenceLevel::Medium,
        _ => ConfidenceLevel::Low,
    }
}
