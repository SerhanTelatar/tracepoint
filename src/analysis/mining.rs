//! Finds workflows that recur across sessions, and measures how they go.
//!
//! Sessions are reduced to steps (`gcloud_run_deploy`, `file_write`). Recurring
//! step sequences are grouped by the set of concrete actions they perform, so the
//! variants of one workflow count together. Everything here is pure: it works on
//! stored closed-vocabulary metadata and never sees a command or a prompt.

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::make_fingerprint;
use crate::database::models::{
    CanonicalToolCategory, EventRecord, ObservationBasis, ObservationRecord, SessionRecord,
};
use crate::privacy::actions::{family_for_action, is_specific_action, ACTION_SEPARATOR};

const MIN_LENGTH: usize = 3;
const MAX_LENGTH: usize = 6;
/// Sessions a workflow or a first-attempt failure must recur in.
const MIN_SESSIONS: usize = 3;
const MAX_WORKFLOWS: usize = 20;
/// Longest a single run may take, in steps. Anything longer is unrelated actions
/// that happen to cover the set.
const MAX_SPAN: usize = 80;
/// First attempts that fail less often than this are ordinary mishaps.
const MIN_FIRST_FAILURE_RATE: f64 = 0.2;

#[derive(Debug, Clone, PartialEq)]
pub enum StepKind {
    /// Where the developer's request began.
    Prompt,
    /// A Tracepoint-issued skill was loaded.
    Skill(String),
    /// A shell action or a tool category.
    Action(String),
}

#[derive(Debug, Clone)]
pub struct Step {
    pub kind: StepKind,
    pub failed: bool,
    /// Epoch seconds.
    pub at: i64,
    pub event_id: String,
}

impl Step {
    fn action(&self) -> Option<&str> {
        match &self.kind {
            StepKind::Action(a) => Some(a),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Trace {
    pub session_id: String,
    pub project_id: String,
    pub provider: String,
    pub start: i64,
    pub steps: Vec<Step>,
}

/// What an opportunity built from mined steps rests on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkflowEvidence {
    /// The concrete actions, in the order of the most common variant.
    pub actions: Vec<String>,
    /// The most common exact step orders, file and inspection steps included.
    pub variants: Vec<Vec<String>>,
    pub sessions: usize,
    /// Share of occurrences in which some step failed. For a single action, the
    /// share of sessions whose first attempt failed.
    pub trouble_rate: f64,
}

#[derive(Debug, Clone, Default)]
pub struct Mined {
    /// Evidence by pattern fingerprint.
    pub evidence: HashMap<String, WorkflowEvidence>,
    pub observations: Vec<ObservationRecord>,
}

pub fn build_traces(sessions: &[SessionRecord], events: &[EventRecord]) -> Vec<Trace> {
    let projects: HashMap<&str, &str> = sessions
        .iter()
        .map(|s| (s.id.as_str(), s.project_id.as_str()))
        .collect();
    let mut by_session: BTreeMap<&str, Vec<(i64, &EventRecord)>> = BTreeMap::new();
    for ev in events {
        if let Ok(ts) = DateTime::parse_from_rfc3339(&ev.timestamp) {
            by_session
                .entry(&ev.session_id)
                .or_default()
                .push((ts.timestamp_millis(), ev));
        }
    }
    by_session
        .into_iter()
        .map(|(session_id, mut events)| {
            events.sort_by_key(|(ts, _)| *ts);
            Trace {
                session_id: session_id.to_string(),
                project_id: projects.get(session_id).unwrap_or(&"proj_unknown").to_string(),
                provider: events[0].1.provider.clone(),
                start: events[0].0 / 1000,
                steps: events.iter().flat_map(|(ts, ev)| steps_of(ev, ts / 1000)).collect(),
            }
        })
        .collect()
}

fn steps_of(ev: &EventRecord, at: i64) -> Vec<Step> {
    let meta: Value = serde_json::from_str(&ev.metadata_json).unwrap_or(Value::Null);
    let text = |key: &str| meta.get(key).and_then(Value::as_str);
    let flag = |key: &str| meta.get(key).and_then(Value::as_bool).unwrap_or(false);
    let step = |kind: StepKind, failed: bool| Step {
        kind,
        failed,
        at,
        event_id: ev.id.clone(),
    };

    let is_prompt = ev.event_type == "prompt_submitted";
    let failed = ev.event_type == "tool_failed" && !flag("is_interrupt");
    if !is_prompt && !matches!(ev.event_type.as_str(), "tool_succeeded" | "tool_failed") {
        return Vec::new();
    }
    let mut steps = Vec::new();
    if is_prompt {
        steps.push(step(StepKind::Prompt, false));
    }
    if let Some(skill) = text("skill_load") {
        steps.push(step(StepKind::Skill(skill.to_string()), false));
        return steps;
    }
    if is_prompt {
        return steps;
    }
    if let Some(seq) = text("action_seq") {
        let actions: Vec<&str> = seq.split(ACTION_SEPARATOR).collect();
        let last = actions.len() - 1;
        let blames_last = flag("action_last");
        steps.extend(actions.iter().enumerate().map(|(i, action)| {
            step(
                StepKind::Action(action.to_string()),
                failed && blames_last && i == last,
            )
        }));
        return steps;
    }
    // Shell lines without an action sequence only navigated or inspected, or
    // predate action sequences.
    let category = CanonicalToolCategory::normalize_legacy(ev.tool_category.as_deref().unwrap_or("other"));
    if text("command_family").is_none() && !matches!(category, "other" | "planning") {
        steps.push(step(StepKind::Action(category.to_string()), failed));
    }
    steps
}

/// Mines recurring workflows and commands whose first attempt keeps failing.
pub fn mine(traces: &[Trace]) -> Mined {
    let mut mined = Mined::default();
    for workflow in mine_workflows(traces, MIN_SESSIONS) {
        let mut key = workflow.evidence.actions.clone();
        key.sort();
        let category = key.join("+");
        let fingerprint = make_fingerprint("action_workflow", "actions", &category);
        for (session, event_ids) in &workflow.occurrences {
            mined.observations.push(observation(
                &traces[*session],
                "action_workflow",
                &category,
                &fingerprint,
                event_ids,
                ObservationBasis::DirectlyObserved,
                format!("Observed the action sequence {}", workflow.evidence.actions.join(" → ")),
            ));
        }
        mined.evidence.insert(fingerprint, workflow.evidence);
    }
    for (action, stat) in first_attempts(traces) {
        let rate = stat.failed.len() as f64 / stat.sessions as f64;
        if stat.failed.len() < MIN_SESSIONS || rate < MIN_FIRST_FAILURE_RATE {
            continue;
        }
        let fingerprint = make_fingerprint("first_attempt_failure", "action", &action);
        for (session, event_id) in &stat.failed {
            mined.observations.push(observation(
                &traces[*session],
                "first_attempt_failure",
                &action,
                &fingerprint,
                std::slice::from_ref(event_id),
                ObservationBasis::Inferred,
                format!("The session's first '{}' failed", action),
            ));
        }
        mined.evidence.insert(
            fingerprint,
            WorkflowEvidence {
                actions: vec![action.clone()],
                variants: Vec::new(),
                sessions: stat.sessions,
                trouble_rate: rate,
            },
        );
    }
    mined
}

fn observation(
    trace: &Trace,
    kind: &str,
    category: &str,
    fingerprint: &str,
    event_ids: &[String],
    basis: ObservationBasis,
    summary: String,
) -> ObservationRecord {
    let at = trace
        .steps
        .iter()
        .find(|s| event_ids.last() == Some(&s.event_id))
        .map_or(trace.start, |s| s.at);
    ObservationRecord {
        id: super::make_observation_id(fingerprint, &trace.session_id, kind),
        observation_type: kind.to_string(),
        category: category.to_string(),
        fingerprint: fingerprint.to_string(),
        session_id: trace.session_id.clone(),
        project_id: trace.project_id.clone(),
        provider: trace.provider.clone(),
        timestamp: DateTime::from_timestamp(at, 0).unwrap_or_default().to_rfc3339(),
        evidence_strength: 0.8,
        basis: basis.as_str().to_string(),
        supporting_event_ids: event_ids.to_vec(),
        summary,
    }
}

struct Workflow {
    evidence: WorkflowEvidence,
    /// Trace index and the events of the first occurrence in it.
    occurrences: BTreeMap<usize, Vec<String>>,
}

#[derive(Default)]
struct Gram {
    sessions: BTreeMap<usize, Vec<String>>,
    occurrences: usize,
    troubled: usize,
}

fn mine_workflows(traces: &[Trace], min_sessions: usize) -> Vec<Workflow> {
    // Exact orders split one workflow into many variants (`add, diff, commit` and
    // `status, add, commit`). Group them by the concrete actions they perform.
    let mut clusters: BTreeMap<Vec<String>, Vec<(Vec<String>, Gram)>> = BTreeMap::new();
    for (steps, gram) in count_grams(traces) {
        if gram.sessions.len() < 2 {
            continue;
        }
        let mut key = specific_actions(&steps);
        key.sort();
        clusters.entry(key).or_default().push((steps, gram));
    }

    let mut workflows: Vec<Workflow> = clusters
        .into_values()
        .filter_map(|mut members| {
            members.sort_by(|a, b| {
                (b.1.sessions.len(), a.0.len()).cmp(&(a.1.sessions.len(), b.0.len()))
            });
            let mut occurrences = BTreeMap::new();
            for (_, gram) in &members {
                for (session, events) in &gram.sessions {
                    occurrences.entry(*session).or_insert_with(|| events.clone());
                }
            }
            if occurrences.len() < min_sessions {
                return None;
            }
            let total: usize = members.iter().map(|(_, g)| g.occurrences).sum();
            let troubled: usize = members.iter().map(|(_, g)| g.troubled).sum();
            Some(Workflow {
                evidence: WorkflowEvidence {
                    actions: specific_actions(&members[0].0),
                    variants: members.iter().take(3).map(|(steps, _)| steps.clone()).collect(),
                    sessions: occurrences.len(),
                    trouble_rate: troubled as f64 / total as f64,
                },
                occurrences,
            })
        })
        .collect();

    // A workflow whose actions are a subset of a larger one seen in as many
    // sessions adds nothing.
    let sizes: Vec<(BTreeSet<String>, usize)> = workflows
        .iter()
        .map(|w| (w.evidence.actions.iter().cloned().collect(), w.evidence.sessions))
        .collect();
    let mut index = 0;
    workflows.retain(|_| {
        let (actions, sessions) = &sizes[index];
        index += 1;
        !sizes.iter().any(|(other, seen)| {
            other.len() > actions.len() && seen >= sessions && actions.is_subset(other)
        })
    });
    // Sessions say how often it recurs, length how much it saves, trouble how
    // badly the agent needs the help.
    let score = |w: &Workflow| {
        let e = &w.evidence;
        (e.sessions * e.actions.len()) as f64 * (1.0 + e.trouble_rate)
    };
    workflows.sort_by(|a, b| score(b).total_cmp(&score(a)));
    workflows.truncate(MAX_WORKFLOWS);
    workflows
}

fn count_grams(traces: &[Trace]) -> BTreeMap<Vec<String>, Gram> {
    let mut grams: BTreeMap<Vec<String>, Gram> = BTreeMap::new();
    for (session, trace) in traces.iter().enumerate() {
        // Collapse repeats (read, read, read) so a pattern describes actions, not
        // how many files were opened. A collapsed step failed if any repeat did.
        let mut steps: Vec<(&str, bool, &str)> = Vec::new();
        for step in &trace.steps {
            let Some(action) = step.action() else {
                continue;
            };
            match steps.last_mut() {
                Some(last) if last.0 == action => last.1 |= step.failed,
                _ => steps.push((action, step.failed, &step.event_id)),
            }
        }
        for length in MIN_LENGTH..=MAX_LENGTH {
            for window in steps.windows(length) {
                let tokens: Vec<String> = window.iter().map(|s| s.0.to_string()).collect();
                if specific_actions(&tokens).len() < 2 {
                    continue;
                }
                let gram = grams.entry(tokens).or_default();
                gram.occurrences += 1;
                gram.troubled += usize::from(window.iter().any(|s| s.1));
                gram.sessions
                    .entry(session)
                    .or_insert_with(|| window.iter().map(|s| s.2.to_string()).collect());
            }
        }
    }
    grams
}

/// Distinct concrete actions in order of first appearance.
fn specific_actions(steps: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for step in steps {
        if is_specific_action(step) && !out.contains(step) {
            out.push(step.clone());
        }
    }
    out
}

#[derive(Default)]
struct FirstAttempts {
    sessions: usize,
    failed: Vec<(usize, String)>,
}

fn first_attempts(traces: &[Trace]) -> BTreeMap<String, FirstAttempts> {
    let mut stats: BTreeMap<String, FirstAttempts> = BTreeMap::new();
    for (session, trace) in traces.iter().enumerate() {
        let mut seen = BTreeSet::new();
        for step in &trace.steps {
            let Some(action) = step.action() else {
                continue;
            };
            if !is_specific_action(action) || reports_on_code(action) || !seen.insert(action) {
                continue;
            }
            let stat = stats.entry(action.to_string()).or_default();
            stat.sessions += 1;
            if step.failed {
                stat.failed.push((session, step.event_id.clone()));
            }
        }
    }
    stats
}

/// Tests, builds and linters fail to report on the code. That is their job.
fn reports_on_code(action: &str) -> bool {
    matches!(
        family_for_action(action),
        "cargo_test" | "js_test" | "python_test" | "go_test" | "test_runner" | "cargo_build"
            | "js_build" | "go_build" | "build_tool" | "lint_format"
    )
}

// ---------------------------------------------------------------------------
// Measuring a workflow with and without its skill

/// One run of a workflow in a session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    /// Steps from the first action of the workflow until all of them succeeded.
    pub span: usize,
    /// Steps between the prompt and the first action: looking around first.
    pub discovery: usize,
    pub failures: usize,
    pub seconds: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Summary {
    pub runs: usize,
    pub span: f64,
    pub discovery: f64,
    pub seconds: f64,
    /// Failed steps per run, on average.
    pub failures: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Helps,
    Worse,
    Unused,
    NoEffect,
    Insufficient,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Helps => "helps",
            Self::Worse => "worse",
            Self::Unused => "unused",
            Self::NoEffect => "no-effect",
            Self::Insufficient => "insufficient",
        }
    }
}

impl Impact {
    /// What to do about the verdict. Always a suggestion: the comparison is
    /// observational, so Tracepoint never removes a skill itself.
    pub fn advice(&self) -> &'static str {
        match self.verdict {
            Verdict::Helps => "Keep the skill.",
            Verdict::Worse => {
                "Consider removing the skill, unless the work itself got harder in this period."
            }
            Verdict::NoEffect => {
                "Simplify the skill first. If the next check still shows no effect, remove it."
            }
            Verdict::Unused if self.loaded.runs == 0 => {
                "No run used the skill. Check that it is installed under this exact name, then rewrite its description to match how you ask for this work."
            }
            Verdict::Unused => {
                "Rewrite the skill's description to match how you ask for this work. If it still goes unused, remove it."
            }
            Verdict::Insufficient => "Wait. There are too few runs to judge.",
        }
    }

    /// Whether the advice can end in removing the skill.
    pub fn may_remove(&self) -> bool {
        matches!(self.verdict, Verdict::Worse | Verdict::NoEffect | Verdict::Unused)
    }
}

#[derive(Debug, Clone)]
pub struct Impact {
    pub verdict: Verdict,
    pub loaded: Summary,
    pub without: Summary,
    /// Runs since adoption in which the skill was not loaded.
    pub not_loaded: usize,
    /// `without` holds only runs from before adoption. Otherwise it also holds
    /// later runs where the agent chose not to load the skill, which lean
    /// towards the easy cases.
    pub compares_with_before: bool,
}

/// Runs each side needs before the comparison says anything.
pub const MIN_RUNS: usize = 5;

/// First run of the workflow in every session. Stored at adoption, because the
/// events it comes from expire.
pub fn baseline_runs(traces: &[Trace], actions: &[String]) -> Vec<Run> {
    traces
        .iter()
        .filter_map(|t| find_run(&t.steps, actions, 0))
        .collect()
}

pub fn measure_impact(
    traces: &[Trace],
    actions: &[String],
    skill: &str,
    adopted_at: i64,
    baseline: &[Run],
) -> Impact {
    let mut loaded = Vec::new();
    let mut not_loaded = Vec::new();
    for trace in traces {
        let load = trace
            .steps
            .iter()
            .position(|s| matches!(&s.kind, StepKind::Skill(name) if name == skill));
        match load {
            // Runs before the load in the same session went without the skill.
            Some(at) => loaded.extend(find_run(&trace.steps, actions, at)),
            None if trace.start >= adopted_at => {
                not_loaded.extend(find_run(&trace.steps, actions, 0))
            }
            None => {}
        }
    }
    let compares_with_before = baseline.len() >= MIN_RUNS;
    let mut without = baseline.to_vec();
    if !compares_with_before {
        without.extend(not_loaded.iter().cloned());
    }
    let (loaded, without) = (summarize(&loaded), summarize(&without));
    Impact {
        verdict: judge(&loaded, &without, not_loaded.len()),
        loaded,
        without,
        not_loaded: not_loaded.len(),
        compares_with_before,
    }
}

fn judge(loaded: &Summary, without: &Summary, not_loaded: usize) -> Verdict {
    // Mostly skipped since adoption: whatever it does, the agent does not reach for it.
    if not_loaded >= MIN_RUNS && loaded.runs * 2 < not_loaded {
        return Verdict::Unused;
    }
    if loaded.runs < MIN_RUNS || without.runs < MIN_RUNS {
        return Verdict::Insufficient;
    }
    // A fifth shorter, or a quarter fewer failures per run, without losing on the
    // other measure.
    let shorter = loaded.span <= without.span * 0.8 && loaded.failures <= without.failures + 0.1;
    let calmer = loaded.failures <= without.failures - 0.25 && loaded.span <= without.span * 1.1;
    if shorter || calmer {
        return Verdict::Helps;
    }
    if loaded.span >= without.span * 1.25 || loaded.failures >= without.failures + 0.25 {
        return Verdict::Worse;
    }
    Verdict::NoEffect
}

fn summarize(runs: &[Run]) -> Summary {
    let failures: usize = runs.iter().map(|r| r.failures).sum();
    Summary {
        runs: runs.len(),
        span: median(runs.iter().map(|r| r.span as f64)),
        discovery: median(runs.iter().map(|r| r.discovery as f64)),
        seconds: median(runs.iter().map(|r| r.seconds as f64)),
        failures: failures as f64 / runs.len().max(1) as f64,
    }
}

fn median(values: impl Iterator<Item = f64>) -> f64 {
    let mut sorted: Vec<f64> = values.collect();
    sorted.sort_by(f64::total_cmp);
    let middle = sorted.len() / 2;
    match sorted.len() {
        0 => 0.0,
        n if n % 2 == 1 => sorted[middle],
        _ => (sorted[middle - 1] + sorted[middle]) / 2.0,
    }
}

/// The earliest window from `from` that starts on one of the workflow's actions
/// and completes all of them. When some action never succeeds, the window ends at
/// the last attempt, so an abandoned run still counts with its failures.
fn find_run(steps: &[Step], actions: &[String], from: usize) -> Option<Run> {
    let wanted: BTreeSet<&str> = actions.iter().map(String::as_str).collect();
    let is_wanted = |s: &Step| s.action().is_some_and(|a| wanted.contains(a));
    let mut abandoned = None;
    for start in (from..steps.len()).filter(|i| is_wanted(&steps[*i])) {
        let mut attempted = BTreeSet::new();
        let mut succeeded = BTreeSet::new();
        let mut last_attempt = start;
        for (offset, step) in steps[start..].iter().take(MAX_SPAN).enumerate() {
            if !is_wanted(step) {
                continue;
            }
            last_attempt = start + offset;
            attempted.extend(step.action());
            if !step.failed {
                succeeded.extend(step.action());
            }
            if succeeded.len() == wanted.len() {
                let start = tighten(steps, start, last_attempt, &is_wanted);
                return Some(measure(steps, start, last_attempt));
            }
        }
        if attempted.len() == wanted.len() && abandoned.is_none() {
            abandoned = Some((start, last_attempt));
        }
    }
    abandoned.map(|(start, end)| measure(steps, start, end))
}

/// Moves the start past actions that succeeded and were run again before the
/// workflow completed: that earlier use belonged to other work. A failed step
/// stays, since the later one is its retry.
fn tighten(steps: &[Step], start: usize, end: usize, is_wanted: &impl Fn(&Step) -> bool) -> usize {
    let mut start = start;
    while !steps[start].failed
        && steps[start + 1..=end].iter().any(|s| s.action() == steps[start].action())
    {
        let Some(next) = (start + 1..=end).find(|i| is_wanted(&steps[*i])) else {
            break;
        };
        start = next;
    }
    start
}

fn measure(steps: &[Step], start: usize, end: usize) -> Run {
    let window: Vec<&Step> = steps[start..=end].iter().filter(|s| s.action().is_some()).collect();
    let request = steps[..start]
        .iter()
        .rposition(|s| s.kind == StepKind::Prompt)
        .map_or(0, |i| i + 1);
    Run {
        span: window.len(),
        discovery: steps[request..start].iter().filter(|s| s.action().is_some()).count(),
        failures: window.iter().filter(|s| s.failed).count(),
        seconds: steps[end].at - steps[start].at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SKILL: &str = "tp-73d022602521";

    fn step(token: &str) -> Step {
        let (token, failed) = match token.strip_suffix('!') {
            Some(t) => (t, true),
            None => (token, false),
        };
        let kind = match token {
            "<prompt>" => StepKind::Prompt,
            "<skill>" => StepKind::Skill(SKILL.to_string()),
            other => StepKind::Action(other.to_string()),
        };
        Step { kind, failed, at: 0, event_id: String::new() }
    }

    /// A step ending in `!` failed.
    fn trace(id: &str, start: i64, steps: &[&str]) -> Trace {
        let mut steps: Vec<Step> = steps.iter().map(|s| step(s)).collect();
        for (i, s) in steps.iter_mut().enumerate() {
            s.at = start + i as i64 * 10;
            s.event_id = format!("{}-{}", id, i);
        }
        Trace {
            session_id: id.to_string(),
            project_id: "proj_a".to_string(),
            provider: "claude-code".to_string(),
            start,
            steps,
        }
    }

    fn workflows(traces: &[Trace]) -> Vec<WorkflowEvidence> {
        mine_workflows(traces, 3).into_iter().map(|w| w.evidence).collect()
    }

    #[test]
    fn groups_the_variants_of_one_workflow_and_counts_their_sessions_together() {
        let direct = ["file_write", "npm_typecheck", "vitest", "git_commit"];
        let reading = ["npm_typecheck", "file_read", "vitest", "git_commit"];
        let found = workflows(&[
            trace("a", 0, &direct),
            trace("b", 0, &direct),
            trace("c", 0, &reading),
            trace("d", 0, &reading),
            trace("e", 0, &["file_read", "file_write", "file_read"]),
        ]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].actions, ["npm_typecheck", "vitest", "git_commit"]);
        assert_eq!(found[0].sessions, 4);
        assert!(found[0].variants.len() > 1);
    }

    #[test]
    fn ignores_file_tools_inspection_and_unknown_programs() {
        let churn = ["file_read", "file_write", "git_status", "git_diff", "other_program", "local_script"];
        let traces: Vec<Trace> = ["a", "b", "c", "d"].iter().map(|id| trace(id, 0, &churn)).collect();
        assert!(workflows(&traces).is_empty());
    }

    #[test]
    fn needs_the_workflow_in_enough_sessions() {
        let steps = ["make_build", "make_test", "make_deploy"];
        assert!(workflows(&[trace("a", 0, &steps), trace("b", 0, &steps)]).is_empty());
    }

    #[test]
    fn counts_failed_runs_as_trouble() {
        let good = ["make_build", "make_test", "make_deploy"];
        let bad = ["make_build", "make_test", "make_deploy!"];
        let found = workflows(&[
            trace("a", 0, &bad),
            trace("b", 0, &good),
            trace("c", 0, &good),
            trace("d", 0, &bad),
        ]);
        assert_eq!(found[0].trouble_rate, 0.5);
    }

    #[test]
    fn reports_first_attempts_that_keep_failing_except_tests_and_builds() {
        let steps = ["xcrun_simctl_delete!", "xcrun_simctl_delete", "npm_test!", "git_push"];
        let traces: Vec<Trace> = ["a", "b", "c"].iter().map(|id| trace(id, 0, &steps)).collect();
        let mined = mine(&traces);
        let found: BTreeSet<&str> = mined
            .observations
            .iter()
            .filter(|o| o.observation_type == "first_attempt_failure")
            .map(|o| o.category.as_str())
            .collect();
        assert_eq!(found, BTreeSet::from(["xcrun_simctl_delete"]));
    }

    fn actions() -> Vec<String> {
        ["make_build", "make_test", "make_deploy"].map(String::from).to_vec()
    }

    /// The workflow with extra reads inside it, optionally loading the skill first.
    fn run(id: usize, start: i64, detours: usize, load: bool, end: &str) -> Trace {
        let mut steps = vec!["<prompt>"];
        if load {
            steps.push("<skill>");
        }
        steps.push("make_build");
        steps.extend(std::iter::repeat_n("file_read", detours));
        steps.extend(["make_test", end]);
        trace(&format!("{}-{}-{}", id, start, load), start, &steps)
    }

    fn impact(before: &[Trace], after: &[Trace]) -> Impact {
        let baseline = baseline_runs(before, &actions());
        let all = [before, after].concat();
        measure_impact(&all, &actions(), SKILL, 50, &baseline)
    }

    #[test]
    fn helps_when_runs_with_the_skill_are_clearly_shorter() {
        let before: Vec<Trace> = (0..5).map(|i| run(i, 1, 10, false, "make_deploy")).collect();
        let after: Vec<Trace> = (0..5).map(|i| run(i, 100, 1, true, "make_deploy")).collect();
        let result = impact(&before, &after);
        assert_eq!(result.verdict, Verdict::Helps);
        assert_eq!((result.loaded.runs, result.loaded.span), (5, 4.0));
        assert_eq!((result.without.runs, result.without.span), (5, 13.0));
        assert_eq!(result.without.seconds, 120.0);
        assert!(result.compares_with_before);
    }

    #[test]
    fn worse_when_runs_with_the_skill_fail_more() {
        let before: Vec<Trace> = (0..5).map(|i| run(i, 1, 2, false, "make_deploy")).collect();
        let after: Vec<Trace> = (0..5).map(|i| run(i, 100, 2, true, "make_deploy!")).collect();
        let result = impact(&before, &after);
        assert_eq!(result.verdict, Verdict::Worse);
        assert!(result.may_remove() && result.advice().contains("removing"));
    }

    #[test]
    fn unused_when_the_agent_runs_the_workflow_without_loading_the_skill() {
        let mut after: Vec<Trace> = (0..6).map(|i| run(i, 100, 2, false, "make_deploy")).collect();
        after.push(run(9, 100, 2, true, "make_deploy"));
        let result = impact(&[], &after);
        assert_eq!(result.verdict, Verdict::Unused);
        assert!(result.advice().starts_with("Rewrite"));
        after.pop();
        assert!(impact(&[], &after).advice().starts_with("No run used the skill"));
        assert_eq!(result.not_loaded, 6);
    }

    #[test]
    fn a_few_runs_prove_nothing() {
        let before: Vec<Trace> = (0..5).map(|i| run(i, 1, 10, false, "make_deploy")).collect();
        let after: Vec<Trace> = (0..4).map(|i| run(i, 100, 0, true, "make_deploy")).collect();
        assert_eq!(impact(&before, &after).verdict, Verdict::Insufficient);
    }

    #[test]
    fn earlier_unrelated_use_of_an_action_is_not_part_of_the_run() {
        let steps = trace("a", 0, &[
            "make_build", "file_read", "file_write", "make_build", "make_test!", "make_test", "make_deploy",
        ]);
        let runs = baseline_runs(&[steps], &actions());
        assert_eq!((runs[0].span, runs[0].failures), (4, 1));
    }

    #[test]
    fn a_single_action_run_lasts_until_it_succeeds() {
        let steps = trace("a", 0, &["xcrun_simctl_delete!", "file_read", "xcrun_simctl_delete"]);
        let runs = baseline_runs(&[steps], &["xcrun_simctl_delete".to_string()]);
        assert_eq!(runs, [Run { span: 3, discovery: 0, failures: 1, seconds: 20 }]);
    }
}
