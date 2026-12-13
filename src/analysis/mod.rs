//! Deterministic, rule-based friction and workflow observation engine.
//!
//! Converts normalized events into compact analytical observations without
//! calling any LLM or generating embeddings. Clearly distinguishes directly
//! observed facts from inferred behavioral signals.

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::config::{hex_encode, AnalysisConfig, AppConfig};
use crate::database::models::{EventRecord, ObservationBasis, ObservationRecord, SessionRecord};
use crate::database::Database;
use crate::opportunities::evaluate_opportunities;
use crate::patterns::aggregate_patterns;

#[derive(Debug, Clone)]
pub struct AnalysisSummary {
    pub observations_upserted: usize,
    pub patterns_upserted: usize,
    pub opportunities_evaluated: usize,
}

/// Runs the full deterministic pipeline: events -> observations -> patterns -> opportunities.
pub fn run_full_analysis(db: &mut Database, config: &AppConfig) -> Result<AnalysisSummary> {
    let sessions = db.list_sessions(None)?;
    let events = db.list_events(None)?;

    let observations = detect_observations(&sessions, &events, &config.analysis);
    let observations_upserted = db.upsert_observations(&observations)?;

    // Aggregate over ALL retained observations (including those older than event retention).
    let all_observations = db.list_observations(None)?;
    let patterns = aggregate_patterns(&all_observations, &config.opportunities);
    let patterns_upserted = db.upsert_patterns(&patterns)?;

    let all_patterns = db.list_patterns(true)?;
    let opportunities_evaluated =
        evaluate_opportunities(db, &all_patterns, &config.opportunities)?;

    Ok(AnalysisSummary {
        observations_upserted,
        patterns_upserted,
        opportunities_evaluated,
    })
}

/// Pure deterministic function mapping sessions + events to compact observations.
pub fn detect_observations(
    sessions: &[SessionRecord],
    events: &[EventRecord],
    config: &AnalysisConfig,
) -> Vec<ObservationRecord> {
    let session_map: HashMap<&str, &SessionRecord> =
        sessions.iter().map(|s| (s.id.as_str(), s)).collect();

    let mut events_by_session: BTreeMap<&str, Vec<&EventRecord>> = BTreeMap::new();
    for ev in events {
        events_by_session
            .entry(ev.session_id.as_str())
            .or_default()
            .push(ev);
    }

    let mut observations = Vec::new();

    for (session_id, mut sess_events) in events_by_session {
        sess_events.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        let (project_id, provider) = match session_map.get(session_id) {
            Some(s) => (s.project_id.as_str(), s.provider.as_str()),
            None => (
                "proj_unknown",
                sess_events
                    .first()
                    .map(|e| e.provider.as_str())
                    .unwrap_or("unknown"),
            ),
        };

        detect_repeated_failures(session_id, project_id, provider, &sess_events, &mut observations);
        detect_retry_loops(
            session_id,
            project_id,
            provider,
            &sess_events,
            config,
            &mut observations,
        );
        detect_recurring_workflows(session_id, project_id, provider, &sess_events, &mut observations);
        detect_repeated_corrections(session_id, project_id, provider, &sess_events, &mut observations);
        detect_possible_workarounds(
            session_id,
            project_id,
            provider,
            &sess_events,
            config,
            &mut observations,
        );
        detect_api_turn_failures(session_id, project_id, provider, &sess_events, &mut observations);
    }

    observations
}

fn parse_meta(ev: &EventRecord) -> Value {
    serde_json::from_str(&ev.metadata_json).unwrap_or(Value::Null)
}

fn meta_str<'a>(meta: &'a Value, key: &str) -> Option<&'a str> {
    meta.get(key).and_then(Value::as_str)
}

fn meta_bool(meta: &Value, key: &str) -> bool {
    meta.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn parse_ts(ts: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

fn make_fingerprint(obs_type: &str, category: &str, detail_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:fp:v1:");
    hasher.update(obs_type.as_bytes());
    hasher.update(b":");
    hasher.update(category.as_bytes());
    hasher.update(b":");
    hasher.update(detail_key.as_bytes());
    format!("fp_{}", hex_encode(&hasher.finalize()[..8]))
}

fn make_observation_id(fingerprint: &str, session_id: &str, slot: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:obs:v1:");
    hasher.update(fingerprint.as_bytes());
    hasher.update(b":");
    hasher.update(session_id.as_bytes());
    hasher.update(b":");
    hasher.update(slot.as_bytes());
    format!("obs_{}", hex_encode(&hasher.finalize()[..8]))
}

fn tool_target_label(ev: &EventRecord, meta: &Value) -> String {
    let raw_cat = ev.tool_category.as_deref().unwrap_or("other");
    let cat = crate::database::models::CanonicalToolCategory::normalize_legacy(raw_cat);
    if let Some(cmd) = meta_str(meta, "command_family") {
        // Use canonical command family directly so `Bash` (Claude/Codex),
        // `run_shell_command` (Gemini), `run_command` (Antigravity),
        // `afterShellExecution` (Cursor), `post_run_command` (Windsurf), etc.
        // aggregate into the exact same cross-provider fingerprint.
        let refined = crate::privacy::canonical_category_for_command_family(cmd).as_str();
        format!("{}:{}", refined, cmd)
    } else if let Some(fg) = meta_str(meta, "file_group") {
        format!("{}:{}", cat, fg)
    } else {
        cat.to_string()
    }
}

/// A. Repeated failures (directly observed tool/command/build/test failures).
fn detect_repeated_failures(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut grouped: BTreeMap<(String, String), Vec<&EventRecord>> = BTreeMap::new();

    for ev in events {
        if ev.event_type != "tool_failed" {
            continue;
        }
        let meta = parse_meta(ev);
        if meta_bool(&meta, "is_interrupt") || ev.status.as_deref() == Some("interrupted") {
            continue;
        }
        let target = tool_target_label(ev, &meta);
        let error_class = meta_str(&meta, "error_class")
            .unwrap_or("unknown_error")
            .to_string();
        grouped.entry((target, error_class)).or_default().push(ev);
    }

    for ((target, error_class), failures) in grouped {
        let count = failures.len();
        let category = format!("{}:{}", target, error_class);
        let fingerprint = make_fingerprint("repeated_failure", &target, &error_class);
        let id = make_observation_id(&fingerprint, session_id, "failures");
        let timestamp = failures
            .last()
            .map(|e| e.timestamp.clone())
            .unwrap_or_default();
        let strength = match count {
            1 => 0.55,
            2 => 0.75,
            _ => 0.92,
        };
        let supporting_event_ids = failures.iter().map(|e| e.id.clone()).collect();
        let summary = format!(
            "Directly observed {} tool failure(s) in '{}' classified as '{}'",
            count, target, error_class
        );
        out.push(ObservationRecord {
            id,
            observation_type: "repeated_failure".to_string(),
            category,
            fingerprint,
            session_id: session_id.to_string(),
            project_id: project_id.to_string(),
            provider: provider.to_string(),
            timestamp,
            evidence_strength: strength,
            basis: ObservationBasis::DirectlyObserved.as_str().to_string(),
            supporting_event_ids,
            summary,
        });
    }
}

/// B. Retry loops (inferred): requires a failure followed by repeated attempts
/// of the same tool/command family within `retry_window_seconds`.
fn detect_retry_loops(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    config: &AnalysisConfig,
    out: &mut Vec<ObservationRecord>,
) {
    let tool_events: Vec<(&EventRecord, String, bool)> = events
        .iter()
        .filter(|e| matches!(e.event_type.as_str(), "tool_succeeded" | "tool_failed"))
        .map(|e| {
            let meta = parse_meta(e);
            let target = tool_target_label(e, &meta);
            let is_failure =
                e.event_type == "tool_failed" && !meta_bool(&meta, "is_interrupt");
            (*e, target, is_failure)
        })
        .collect();

    let mut seen_targets: BTreeSet<String> = BTreeSet::new();

    for i in 0..tool_events.len() {
        let (start_ev, ref target, start_failed) = tool_events[i];
        if !start_failed || seen_targets.contains(target) {
            continue;
        }
        let Some(start_ts) = parse_ts(&start_ev.timestamp) else {
            continue;
        };

        let mut cluster_ids = vec![start_ev.id.clone()];
        let mut fail_count = 1usize;
        let mut last_ts = start_ev.timestamp.clone();

        for (ev, next_target, next_failed) in tool_events.iter().skip(i + 1) {
            if next_target != target {
                continue;
            }
            if let Some(ts) = parse_ts(&ev.timestamp) {
                if (ts - start_ts).num_seconds() <= config.retry_window_seconds {
                    cluster_ids.push(ev.id.clone());
                    if *next_failed {
                        fail_count += 1;
                    }
                    last_ts = ev.timestamp.clone();
                } else {
                    break;
                }
            }
        }

        if cluster_ids.len() >= config.retry_min_attempts {
            seen_targets.insert(target.clone());
            let fingerprint = make_fingerprint("retry_loop", target, "post_failure_retry");
            let id = make_observation_id(&fingerprint, session_id, "retry");
            let strength = if fail_count >= 2 { 0.85 } else { 0.68 };
            let summary = format!(
                "Inferred retry loop on '{}': {} attempts ({} failure(s)) within {}s",
                target,
                cluster_ids.len(),
                fail_count,
                config.retry_window_seconds
            );
            out.push(ObservationRecord {
                id,
                observation_type: "retry_loop".to_string(),
                category: target.clone(),
                fingerprint,
                session_id: session_id.to_string(),
                project_id: project_id.to_string(),
                provider: provider.to_string(),
                timestamp: last_ts,
                evidence_strength: strength,
                basis: ObservationBasis::Inferred.as_str().to_string(),
                supporting_event_ids: cluster_ids,
                summary,
            });
        }
    }
}

/// C. Recurring workflows (directly observed task categories and command families per session).
fn detect_recurring_workflows(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut task_groups: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
    let mut command_groups: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();

    for ev in events {
        let meta = parse_meta(ev);
        if ev.event_type == "prompt_submitted" {
            if let Some(cat) = meta_str(&meta, "task_category") {
                task_groups.entry(cat.to_string()).or_default().push(ev);
            }
        } else if matches!(ev.event_type.as_str(), "tool_succeeded" | "tool_failed") {
            if let Some(cmd_fam) = meta_str(&meta, "command_family") {
                command_groups
                    .entry(cmd_fam.to_string())
                    .or_default()
                    .push(ev);
            }
        }
    }

    for (task_cat, evs) in task_groups {
        let fingerprint = make_fingerprint("recurring_workflow", "task", &task_cat);
        let id = make_observation_id(&fingerprint, session_id, "task");
        let timestamp = evs.last().map(|e| e.timestamp.clone()).unwrap_or_default();
        let supporting_event_ids = evs.iter().map(|e| e.id.clone()).collect();
        let summary = format!(
            "Directly observed '{}' prompt category ({} prompt(s) in session)",
            task_cat,
            evs.len()
        );
        out.push(ObservationRecord {
            id,
            observation_type: "recurring_workflow".to_string(),
            category: format!("task:{}", task_cat),
            fingerprint,
            session_id: session_id.to_string(),
            project_id: project_id.to_string(),
            provider: provider.to_string(),
            timestamp,
            evidence_strength: if evs.len() >= 2 { 0.75 } else { 0.60 },
            basis: ObservationBasis::DirectlyObserved.as_str().to_string(),
            supporting_event_ids,
            summary,
        });
    }

    for (cmd_fam, evs) in command_groups {
        // Require at least 2 invocations of a shell family in a session to record as workflow.
        if evs.len() < 2 {
            continue;
        }
        let fingerprint = make_fingerprint("recurring_workflow", "command", &cmd_fam);
        let id = make_observation_id(&fingerprint, session_id, "command");
        let timestamp = evs.last().map(|e| e.timestamp.clone()).unwrap_or_default();
        let supporting_event_ids = evs.iter().map(|e| e.id.clone()).collect();
        let summary = format!(
            "Directly observed repeated '{}' command workflow ({} invocation(s) in session)",
            cmd_fam,
            evs.len()
        );
        out.push(ObservationRecord {
            id,
            observation_type: "recurring_workflow".to_string(),
            category: format!("command:{}", cmd_fam),
            fingerprint,
            session_id: session_id.to_string(),
            project_id: project_id.to_string(),
            provider: provider.to_string(),
            timestamp,
            evidence_strength: 0.70,
            basis: ObservationBasis::DirectlyObserved.as_str().to_string(),
            supporting_event_ids,
            summary,
        });
    }
}

/// D. Repeated corrections (inferred from prompt correction signals & post-failure edits).
fn detect_repeated_corrections(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut correction_events: Vec<(&EventRecord, String)> = Vec::new();

    for ev in events {
        if ev.event_type != "prompt_submitted" {
            continue;
        }
        let meta = parse_meta(ev);
        let signal = meta_str(&meta, "correction_signal").unwrap_or("none");
        if signal != "none" {
            let task = meta_str(&meta, "task_category")
                .unwrap_or("general_exploration")
                .to_string();
            correction_events.push((ev, task));
        }
    }

    // Require either >= 2 correction prompts in a session OR a correction prompt
    // directly following a tool failure inside the same session.
    let had_tool_failure = events.iter().any(|e| e.event_type == "tool_failed");
    if correction_events.len() >= 2 || (correction_events.len() == 1 && had_tool_failure) {
        // Group by dominant task category in the correction prompts.
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for (_, task) in &correction_events {
            *counts.entry(task.as_str()).or_default() += 1;
        }
        let dominant_task = counts
            .into_iter()
            .max_by_key(|(_, c)| *c)
            .map(|(t, _)| t)
            .unwrap_or("general_exploration");

        let fingerprint = make_fingerprint("repeated_correction", dominant_task, "correction_loop");
        let id = make_observation_id(&fingerprint, session_id, "corrections");
        let timestamp = correction_events
            .last()
            .map(|(e, _)| e.timestamp.clone())
            .unwrap_or_default();
        let supporting_event_ids = correction_events
            .iter()
            .map(|(e, _)| e.id.clone())
            .collect();
        let strength = if correction_events.len() >= 2 && had_tool_failure {
            0.82
        } else if correction_events.len() >= 2 {
            0.70
        } else {
            0.58
        };
        let summary = format!(
            "Inferred correction loop around '{}' ({} correction-signaled prompt(s); prompt text not stored)",
            dominant_task,
            correction_events.len()
        );
        out.push(ObservationRecord {
            id,
            observation_type: "repeated_correction".to_string(),
            category: dominant_task.to_string(),
            fingerprint,
            session_id: session_id.to_string(),
            project_id: project_id.to_string(),
            provider: provider.to_string(),
            timestamp,
            evidence_strength: strength,
            basis: ObservationBasis::Inferred.as_str().to_string(),
            supporting_event_ids,
            summary,
        });
    }
}

/// E. Possible workarounds (inferred): a non-interrupt tool failure followed closely
/// by switching to a different tool category (e.g. falling back from `mcp_tool` or
/// `file_write` to `shell_command`) that succeeds.
fn detect_possible_workarounds(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    config: &AnalysisConfig,
    out: &mut Vec<ObservationRecord>,
) {
    let mut recorded_pairs: BTreeSet<(String, String)> = BTreeSet::new();

    for i in 0..events.len() {
        let failed = events[i];
        if failed.event_type != "tool_failed" {
            continue;
        }
        let fail_meta = parse_meta(failed);
        if meta_bool(&fail_meta, "is_interrupt") {
            continue;
        }
        let Some(fail_cat) = failed.tool_category.as_deref() else {
            continue;
        };
        let Some(fail_ts) = parse_ts(&failed.timestamp) else {
            continue;
        };

        // Look ahead up to 4 events within the retry window for a fallback tool succeeding.
        for candidate in events.iter().skip(i + 1).take(4) {
            if candidate.event_type != "tool_succeeded" {
                continue;
            }
            let Some(cand_cat) = candidate.tool_category.as_deref() else {
                continue;
            };
            if cand_cat == fail_cat || cand_cat == "file_read" || cand_cat == "search" {
                continue;
            }
            if let Some(cand_ts) = parse_ts(&candidate.timestamp) {
                if (cand_ts - fail_ts).num_seconds() <= config.retry_window_seconds {
                    let pair = (fail_cat.to_string(), cand_cat.to_string());
                    if recorded_pairs.insert(pair.clone()) {
                        let category = format!("{}_to_{}", pair.0, pair.1);
                        let fingerprint =
                            make_fingerprint("possible_workaround", &pair.0, &pair.1);
                        let id = make_observation_id(&fingerprint, session_id, "workaround");
                        let summary = format!(
                            "Inferred possible workaround: '{}' failed, followed by '{}' succeeding within {}s",
                            pair.0, pair.1, config.retry_window_seconds
                        );
                        out.push(ObservationRecord {
                            id,
                            observation_type: "possible_workaround".to_string(),
                            category,
                            fingerprint,
                            session_id: session_id.to_string(),
                            project_id: project_id.to_string(),
                            provider: provider.to_string(),
                            timestamp: candidate.timestamp.clone(),
                            evidence_strength: 0.62,
                            basis: ObservationBasis::Inferred.as_str().to_string(),
                            supporting_event_ids: vec![failed.id.clone(), candidate.id.clone()],
                            summary,
                        });
                    }
                    break;
                }
            }
        }
    }
}

/// F. API / Turn failures (directly observed via Claude Code `StopFailure`).
fn detect_api_turn_failures(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut grouped: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
    for ev in events {
        if ev.event_type != "turn_failed" {
            continue;
        }
        let meta = parse_meta(ev);
        let err_class = meta_str(&meta, "error_class")
            .unwrap_or("rate_limit_or_api_error")
            .to_string();
        grouped.entry(err_class).or_default().push(ev);
    }

    for (err_class, evs) in grouped {
        let fingerprint = make_fingerprint("api_turn_failure", &err_class, "turn_failed");
        let id = make_observation_id(&fingerprint, session_id, "turn_fail");
        let timestamp = evs.last().map(|e| e.timestamp.clone()).unwrap_or_default();
        let supporting_event_ids = evs.iter().map(|e| e.id.clone()).collect();
        let summary = format!(
            "Directly observed {} API/turn failure(s) classified as '{}'",
            evs.len(),
            err_class
        );
        out.push(ObservationRecord {
            id,
            observation_type: "api_turn_failure".to_string(),
            category: err_class,
            fingerprint,
            session_id: session_id.to_string(),
            project_id: project_id.to_string(),
            provider: provider.to_string(),
            timestamp,
            evidence_strength: 0.85,
            basis: ObservationBasis::DirectlyObserved.as_str().to_string(),
            supporting_event_ids,
            summary,
        });
    }
}
