//! Deterministic, rule-based friction and workflow observation engine.
//!
//! Converts normalized events into compact analytical observations without
//! calling any LLM or generating embeddings. Clearly distinguishes directly
//! observed facts from inferred behavioral signals.

pub mod mining;

use anyhow::Result;
use chrono::{DateTime, Utc};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::config::{hex_encode, AnalysisConfig, AppConfig};
use crate::database::models::{EventRecord, ObservationBasis, ObservationRecord, PatternRecord, SessionRecord};
use crate::database::Database;
use crate::opportunities::evaluate_opportunities;
use crate::patterns::aggregate_patterns;
use crate::privacy::actions::{family_for_action, is_opaque_action, ACTION_SEPARATOR};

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

    let mut observations = detect_observations(&sessions, &events, &config.analysis);
    let mined = mining::mine(&mining::build_traces(&sessions, &events));
    observations.extend(mined.observations);
    let observations_upserted = db.upsert_observations(&observations)?;

    // Aggregate over ALL retained observations (including those older than event retention).
    let all_observations = db.list_observations(None)?;
    let mut patterns = aggregate_patterns(&all_observations, &config.opportunities);
    for pattern in &mut patterns {
        judge_mined_pattern(pattern, &mined.evidence);
    }
    let patterns_upserted = db.upsert_patterns(&patterns)?;

    let all_patterns = db.list_patterns(true)?;
    let opportunities_evaluated =
        evaluate_opportunities(db, &all_patterns, &mined.evidence, &config.opportunities)?;

    Ok(AnalysisSummary {
        observations_upserted,
        patterns_upserted,
        opportunities_evaluated,
    })
}

/// Mined patterns are judged on the evidence behind them, which one observation
/// per session does not carry.
fn judge_mined_pattern(
    pattern: &mut PatternRecord,
    evidence: &HashMap<String, mining::WorkflowEvidence>,
) {
    if !matches!(
        pattern.observation_type.as_str(),
        "action_workflow" | "first_attempt_failure"
    ) {
        return;
    }
    let reason = match evidence.get(&pattern.fingerprint) {
        None => "No longer recurs in the retained events, or is now part of a longer workflow.",
        Some(found) => {
            let only_git = found.actions.iter().all(|a| a.starts_with("git_"));
            if found.trouble_rate >= ROUTINE_TROUBLE_RATE || (found.actions.len() > 2 && !only_git) {
                return;
            }
            "Short or git-only sequence that rarely fails; a skill for it would save little."
        }
    };
    pattern.is_noise = true;
    pattern.noise_reason = Some(reason.to_string());
}

/// Below this share of troubled runs, a simple sequence is just routine.
const ROUTINE_TROUBLE_RATE: f64 = 0.1;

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
        detect_semantic_task_intents(session_id, project_id, provider, &sess_events, &mut observations);
        detect_workflow_sequences(session_id, project_id, provider, &sess_events, &mut observations);
        detect_style_instructions(session_id, project_id, provider, &sess_events, &mut observations);
        detect_edit_thrash_loops(session_id, project_id, provider, &sess_events, &mut observations);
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

pub(crate) fn make_fingerprint(obs_type: &str, category: &str, detail_key: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:fp:v1:");
    hasher.update(obs_type.as_bytes());
    hasher.update(b":");
    hasher.update(category.as_bytes());
    hasher.update(b":");
    hasher.update(detail_key.as_bytes());
    format!("fp_{}", hex_encode(&hasher.finalize()[..8]))
}

pub(crate) fn make_observation_id(fingerprint: &str, session_id: &str, slot: &str) -> String {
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

/// The targets a finished tool call exercised, and which of them a failure is
/// attributed to.
///
/// A shell line reports one exit status. It is attributed to the line's last
/// action, unless an inspection or cleanup command ran after it.
struct ToolAttempt {
    targets: Vec<String>,
    blamed: Option<usize>,
}

fn tool_attempt(ev: &EventRecord, meta: &Value) -> ToolAttempt {
    if let Some(seq) = meta_str(meta, "action_seq") {
        let targets: Vec<String> = seq.split(ACTION_SEPARATOR).map(action_label).collect();
        let blamed = meta_bool(meta, "action_last").then(|| targets.len() - 1);
        return ToolAttempt { targets, blamed };
    }
    ToolAttempt {
        targets: vec![tool_target_label(ev, meta)],
        blamed: Some(0),
    }
}

fn action_label(action: &str) -> String {
    let family = family_for_action(action);
    let category = crate::privacy::canonical_category_for_command_family(family).as_str();
    format!("{}:{}", category, action)
}

/// Whether a target names something concrete. Two failures of an opaque target
/// need not have anything in common.
pub(crate) fn is_opaque_target(target: &str) -> bool {
    let name = target.split(':').nth(1).unwrap_or("");
    matches!(name, "shell_other" | "file_inspect") || is_opaque_action(name)
}

pub(crate) fn retry_loop_fingerprint(target: &str) -> String {
    make_fingerprint("retry_loop", target, "consecutive_failures_v2")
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
        let attempt = tool_attempt(ev, &meta);
        let target = match attempt.blamed {
            Some(i) => attempt.targets[i].clone(),
            None => "shell_execution:file_inspect".to_string(),
        };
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

/// B. Retry loops (inferred): the same target fails, is run again and keeps
/// failing within `retry_window_seconds`. The loop ends at its first success, so
/// a single failure followed by normal use of the same command is not a loop.
fn detect_retry_loops(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    config: &AnalysisConfig,
    out: &mut Vec<ObservationRecord>,
) {
    let attempts: Vec<(&EventRecord, ToolAttempt, bool)> = events
        .iter()
        .filter(|e| matches!(e.event_type.as_str(), "tool_succeeded" | "tool_failed"))
        .filter_map(|e| {
            let meta = parse_meta(e);
            if meta_bool(&meta, "is_interrupt") {
                return None;
            }
            Some((*e, tool_attempt(e, &meta), e.event_type == "tool_failed"))
        })
        .collect();

    let mut seen_targets: BTreeSet<String> = BTreeSet::new();

    for (i, (start_ev, start, start_failed)) in attempts.iter().enumerate() {
        let Some(target) = start.blamed.map(|b| &start.targets[b]) else {
            continue;
        };
        if !start_failed || is_opaque_target(target) || seen_targets.contains(target) {
            continue;
        }
        let Some(start_ts) = parse_ts(&start_ev.timestamp) else {
            continue;
        };

        let mut cluster_ids = vec![start_ev.id.clone()];
        let mut fail_count = 1usize;
        let mut last_ts = start_ev.timestamp.clone();

        for (ev, attempt, failed) in attempts.iter().skip(i + 1) {
            let Some(at) = attempt.targets.iter().rposition(|t| t == target) else {
                continue;
            };
            let Some(ts) = parse_ts(&ev.timestamp) else {
                continue;
            };
            if (ts - start_ts).num_seconds() > config.retry_window_seconds {
                break;
            }
            let failed_again = *failed && attempt.blamed == Some(at);
            // The line failed for another reason; this target's own outcome is unknown.
            if *failed && !failed_again {
                continue;
            }
            cluster_ids.push(ev.id.clone());
            last_ts = ev.timestamp.clone();
            if !failed_again {
                break;
            }
            fail_count += 1;
        }

        if fail_count >= 2 && cluster_ids.len() >= config.retry_min_attempts {
            seen_targets.insert(target.clone());
            let fingerprint = retry_loop_fingerprint(target);
            let id = make_observation_id(&fingerprint, session_id, "retry");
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
                evidence_strength: 0.85,
                basis: ObservationBasis::Inferred.as_str().to_string(),
                supporting_event_ids: cluster_ids,
                summary,
            });
        }
    }
}

/// C. Recurring workflows: prompt categories (inferred from words in the prompt) and
/// command families (directly observed).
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
            "Inferred '{}' prompt category from keywords ({} prompt(s) in session)",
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
            basis: ObservationBasis::Inferred.as_str().to_string(),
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

fn fallback_tool(category: &str) -> &str {
    match category {
        "git_operation" | "test_execution" | "build_execution" | "shell_command" => "shell_execution",
        other => other,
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
            // Git, tests and builds are shell commands too; moving between them is
            // ordinary work, not a switch to another tool.
            if fallback_tool(cand_cat) == fallback_tool(fail_cat) || cand_cat == "file_read" || cand_cat == "search" {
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

/// G. Semantic task intents (transient Action × Subject workflow signatures extracted
/// from prompts without ever persisting raw prompt text).
fn detect_semantic_task_intents(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut grouped: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
    let had_failure = events.iter().any(|e| e.event_type == "tool_failed");

    for ev in events {
        if ev.event_type != "prompt_submitted" {
            continue;
        }
        let meta = parse_meta(ev);
        if let Some(sig) = meta_str(&meta, "workflow_signature") {
            if sig != "none" && !sig.is_empty() {
                grouped.entry(sig.to_string()).or_default().push(ev);
            }
        }
    }

    for (sig, evs) in grouped {
        let had_correction = evs.iter().any(|e| {
            let m = parse_meta(e);
            meta_str(&m, "correction_signal").is_some_and(|c| c != "none")
        });
        let fingerprint = make_fingerprint("recurring_task_intent", "intent", &sig);
        let id = make_observation_id(&fingerprint, session_id, "task_intent");
        let timestamp = evs.last().map(|e| e.timestamp.clone()).unwrap_or_default();
        let supporting_event_ids = evs.iter().map(|e| e.id.clone()).collect();
        let strength = match (evs.len() >= 2, had_failure || had_correction) {
            (true, true) => 0.88,
            (false, true) => 0.78,
            (true, false) => 0.72,
            (false, false) => 0.64,
        };
        let friction_note = if had_failure || had_correction {
            " (accompanied by tool failures or correction turns)"
        } else {
            ""
        };
        let summary = format!(
            "Inferred recurring developer task '{}' across {} prompt(s) in session{} [raw prompt discarded]",
            sig,
            evs.len(),
            friction_note
        );
        out.push(ObservationRecord {
            id,
            observation_type: "recurring_task_intent".to_string(),
            category: sig,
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

/// H. Observable multi-step workflow loops combining prompts + tool categories.
fn detect_workflow_sequences(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut has_ui_prompt = false;
    let mut has_api_doc_prompt = false;
    let mut has_env_dep_prompt = false;
    let mut has_correction_prompt = false;
    let mut file_writes = 0usize;
    let mut test_failures = 0usize;
    let mut test_runs = 0usize;
    let mut browser_checks = 0usize;
    let mut shell_failures = 0usize;
    let mut supporting: Vec<String> = Vec::new();
    let last_ts = events.last().map(|e| e.timestamp.clone()).unwrap_or_default();

    for ev in events {
        let meta = parse_meta(ev);
        if ev.event_type == "prompt_submitted" {
            let subj = meta_str(&meta, "task_subject").unwrap_or("general");
            if subj == "ui_layout" {
                has_ui_prompt = true;
                supporting.push(ev.id.clone());
            } else if matches!(subj, "api_docs" | "api_client") {
                has_api_doc_prompt = true;
                supporting.push(ev.id.clone());
            } else if matches!(subj, "local_env" | "dependency_conflict") {
                has_env_dep_prompt = true;
                supporting.push(ev.id.clone());
            }
            if meta_str(&meta, "correction_signal").is_some_and(|c| c != "none") {
                has_correction_prompt = true;
            }
        } else {
            let cat = ev
                .tool_category
                .as_deref()
                .map(crate::database::models::CanonicalToolCategory::normalize_legacy)
                .unwrap_or("other");
            if cat == "file_write" && matches!(ev.event_type.as_str(), "tool_succeeded" | "tool_failed") {
                file_writes += 1;
                supporting.push(ev.id.clone());
            } else if cat == "test_execution" {
                test_runs += 1;
                if ev.event_type == "tool_failed" {
                    test_failures += 1;
                    supporting.push(ev.id.clone());
                }
            } else if cat == "browser_interaction" {
                browser_checks += 1;
                supporting.push(ev.id.clone());
            } else if cat == "shell_execution" && ev.event_type == "tool_failed" {
                shell_failures += 1;
                supporting.push(ev.id.clone());
            }
        }
    }

    let mut sequences: Vec<(&str, f64, String)> = Vec::new();
    if has_ui_prompt && (file_writes >= 1 || browser_checks >= 1) && (browser_checks >= 1 || has_correction_prompt) {
        sequences.push((
            "ui_edit_verify_loop",
            0.80,
            "Inferred UI edit-and-verify loop (UI prompt + file edits / browser checks or corrections)".to_string(),
        ));
    }
    if file_writes >= 2 && test_failures >= 1 && test_runs >= 2 {
        sequences.push((
            "edit_test_fix_loop",
            0.84,
            format!(
                "Observed edit-test-fix cycle ({} file edits, {} test runs, {} test failure(s))",
                file_writes, test_runs, test_failures
            ),
        ));
    }
    if has_api_doc_prompt && file_writes >= 1 {
        sequences.push((
            "api_doc_sync_loop",
            0.74,
            "Inferred API/documentation update cycle (API docs prompt + file edits)".to_string(),
        ));
    }
    if has_env_dep_prompt && shell_failures >= 1 {
        sequences.push((
            "env_dependency_troubleshoot_loop",
            0.80,
            format!(
                "Inferred local environment/dependency troubleshooting loop ({} shell failure(s))",
                shell_failures
            ),
        ));
    }

    for (seq_name, strength, summary) in sequences {
        let fingerprint = make_fingerprint("workflow_sequence", "sequence", seq_name);
        let id = make_observation_id(&fingerprint, session_id, seq_name);
        out.push(ObservationRecord {
            id,
            observation_type: "workflow_sequence".to_string(),
            category: seq_name.to_string(),
            fingerprint,
            session_id: session_id.to_string(),
            project_id: project_id.to_string(),
            provider: provider.to_string(),
            timestamp: last_ts.clone(),
            evidence_strength: strength,
            basis: ObservationBasis::Inferred.as_str().to_string(),
            supporting_event_ids: supporting.iter().take(12).cloned().collect(),
            summary,
        });
    }
}

/// I. Repeated communication / agent-behavior style instructions (e.g. repeatedly
/// telling Claude to be concise or avoid unrelated edits).
fn detect_style_instructions(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut grouped: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
    for ev in events {
        if ev.event_type != "prompt_submitted" {
            continue;
        }
        let meta = parse_meta(ev);
        if let Some(pref) = meta_str(&meta, "style_preference") {
            if pref != "none" && !pref.is_empty() {
                grouped.entry(pref.to_string()).or_default().push(ev);
            }
        }
    }

    for (pref, evs) in grouped {
        let fingerprint = make_fingerprint("repeated_style_instruction", "style", &pref);
        let id = make_observation_id(&fingerprint, session_id, "style");
        let timestamp = evs.last().map(|e| e.timestamp.clone()).unwrap_or_default();
        let supporting_event_ids = evs.iter().map(|e| e.id.clone()).collect();
        let strength = if evs.len() >= 2 { 0.85 } else { 0.72 };
        let summary = format!(
            "Inferred repeated agent instruction '{}' ({} prompt(s) in session; candidate for global rule file)",
            pref,
            evs.len()
        );
        out.push(ObservationRecord {
            id,
            observation_type: "repeated_style_instruction".to_string(),
            category: pref,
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

/// J. Edit-thrash / regression instability loops (repeated file writes on the same
/// file group accompanied by correction/revert/regression prompts).
fn detect_edit_thrash_loops(
    session_id: &str,
    project_id: &str,
    provider: &str,
    events: &[&EventRecord],
    out: &mut Vec<ObservationRecord>,
) {
    let mut writes_by_group: BTreeMap<String, Vec<&EventRecord>> = BTreeMap::new();
    let mut total_writes = 0usize;
    let mut correction_events: Vec<&EventRecord> = Vec::new();
    let mut has_output_correction = false;
    let mut has_ui_context = false;

    for ev in events {
        let meta = parse_meta(ev);
        if ev.event_type == "prompt_submitted" {
            let corr = meta_str(&meta, "correction_signal").unwrap_or("none");
            if corr != "none" {
                correction_events.push(ev);
                if corr == "output_correction" {
                    has_output_correction = true;
                }
            }
            if meta_str(&meta, "task_subject") == Some("ui_layout") {
                has_ui_context = true;
            }
        } else {
            let cat = ev
                .tool_category
                .as_deref()
                .map(crate::database::models::CanonicalToolCategory::normalize_legacy)
                .unwrap_or("other");
            if cat == "file_write"
                && matches!(ev.event_type.as_str(), "tool_succeeded" | "tool_failed")
            {
                total_writes += 1;
                let group = meta_str(&meta, "file_group").unwrap_or("other").to_string();
                if matches!(group.as_str(), "web_markup" | "typescript" | "javascript")
                    && has_ui_context
                {
                    has_ui_context = true;
                }
                writes_by_group.entry(group).or_default().push(ev);
            }
        }
    }

    // Require concrete thrash evidence: >= 3 file writes in the session AND at least one
    // explicit output correction (or >= 2 correction prompts).
    if total_writes < 3 || (!has_output_correction && correction_events.len() < 2) {
        return;
    }

    let dominant_group = writes_by_group
        .iter()
        .max_by_key(|(_, v)| v.len())
        .map(|(k, _)| k.as_str())
        .unwrap_or("other");

    let category = if has_ui_context {
        "ui_design_thrash".to_string()
    } else {
        format!("code_edit_thrash:{}", dominant_group)
    };

    let fingerprint = make_fingerprint("edit_thrash_loop", "thrash", &category);
    let id = make_observation_id(&fingerprint, session_id, "thrash");
    let timestamp = events.last().map(|e| e.timestamp.clone()).unwrap_or_default();

    let mut supporting: Vec<String> = correction_events.iter().map(|e| e.id.clone()).collect();
    if let Some(group_writes) = writes_by_group.get(dominant_group) {
        supporting.extend(group_writes.iter().take(8).map(|e| e.id.clone()));
    }

    let strength = if total_writes >= 5 && correction_events.len() >= 2 {
        0.90
    } else {
        0.78
    };
    let summary = format!(
        "Inferred edit-thrash / regression loop '{}' ({} file writes + {} correction/revert prompt(s) in session)",
        category,
        total_writes,
        correction_events.len()
    );

    out.push(ObservationRecord {
        id,
        observation_type: "edit_thrash_loop".to_string(),
        category,
        fingerprint,
        session_id: session_id.to_string(),
        project_id: project_id.to_string(),
        provider: provider.to_string(),
        timestamp,
        evidence_strength: strength,
        basis: ObservationBasis::Inferred.as_str().to_string(),
        supporting_event_ids: supporting,
        summary,
    });
}
