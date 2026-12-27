//! Evidence-gated tool, automation, and opportunity recommendation engine.
//!
//! Primary goal: surface concrete developer tools, reusable skills, scripts,
//! or mini-projects that speed up the developer's own workflow based on
//! recurring prompt intents, workflow loops, and friction evidence.
//! Secondary goal: note potential standalone/commercial product hypotheses
//! while always disclaiming: "External market demand has not been validated."

use anyhow::Result;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fmt::Write as _;

use crate::analysis::mining::{build_traces, measure_impact, Impact, WorkflowEvidence};
use crate::config::{hex_encode, OpportunityThresholdConfig};
use crate::database::models::{
    AdoptionRecord, ConfidenceLevel, OpportunityEvidence, OpportunityRecord, OpportunityStatus,
    PatternRecord,
};
use crate::database::Database;

pub const MARKET_DEMAND_NOTICE: &str = "External market demand has not been validated.";

/// Evaluates patterns against thresholds and upserts qualifying tool/opportunity candidates.
pub fn evaluate_opportunities(
    db: &mut Database,
    patterns: &[PatternRecord],
    mined: &HashMap<String, WorkflowEvidence>,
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
                            (OpportunityStatus::Dismissed, Some(base), prev.created_at)
                        }
                    }
                    other => (other, None, prev.created_at),
                }
            }
            None => (OpportunityStatus::Suggested, None, now.clone()),
        };

        let confidence = opportunity_confidence(pattern);
        let (title, description, evidence) = build_opportunity_narrative(pattern, mined.get(&pattern.fingerprint));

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

/// Opportunities worth showing: a suggestion whose pattern no longer qualifies
/// (for example one produced by a superseded rule) stays stored but is left out.
/// Anything the developer has acted on is always kept.
pub fn list_visible_opportunities(
    db: &Database,
    thresholds: &OpportunityThresholdConfig,
    status_filter: Option<&str>,
) -> Result<Vec<OpportunityRecord>> {
    let qualifying: BTreeSet<String> = db
        .list_patterns(false)?
        .into_iter()
        .filter(|p| qualifies_for_opportunity(p, thresholds))
        .map(|p| p.id)
        .collect();
    let mut opportunities = db.list_opportunities(status_filter)?;
    opportunities.retain(|o| {
        o.status != OpportunityStatus::Suggested.as_str()
            || o.related_pattern_ids.iter().any(|id| qualifying.contains(id))
    });
    Ok(opportunities)
}

/// Measures every workflow that is still adopted. One dismissed since then is left
/// out, so a skill the developer removed is not reported as unused.
pub fn measure_adopted(db: &Database) -> Result<Vec<(AdoptionRecord, Impact)>> {
    let mut adoptions = Vec::new();
    for adoption in db.list_adoptions()? {
        let status = db.get_opportunity(&adoption.opportunity_id)?.map(|o| o.status);
        if status.as_deref() == Some(OpportunityStatus::Adopted.as_str()) {
            adoptions.push(adoption);
        }
    }
    if adoptions.is_empty() {
        return Ok(Vec::new());
    }
    let traces = build_traces(&db.list_sessions(None)?, &db.list_events(None)?);
    adoptions
        .into_iter()
        .map(|a| {
            let adopted_at = DateTime::parse_from_rfc3339(&a.adopted_at)?.timestamp();
            let impact =
                measure_impact(&traces, &a.actions, &a.skill_name, adopted_at, &a.baseline);
            Ok((a, impact))
        })
        .collect()
}

/// Checks whether a pattern meets evidence thresholds for a tool/opportunity proposal.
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
    // Command families and words in a prompt are context, not evidence of repeated
    // work: using git in many sessions, or mentioning a topic without a recognized
    // action (`work_*`), justifies no tool. Repeated action sequences do.
    if pattern.observation_type == "recurring_workflow"
        || (pattern.observation_type == "recurring_task_intent"
            && pattern.category.starts_with("work_"))
    {
        return false;
    }
    if pattern.observation_count < thresholds.min_observations
        || pattern.distinct_sessions < thresholds.min_sessions
        || pattern.distinct_days < thresholds.min_days
    {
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
    let new_context = pattern.affected_project_count > prev_projects
        || pattern.distinct_sessions >= prev_sessions + 2;
    grew_observations && new_context
}

fn opportunity_confidence(pattern: &PatternRecord) -> ConfidenceLevel {
    let base = ConfidenceLevel::parse(&pattern.confidence);
    if pattern.affected_project_count >= 2 || pattern.providers.len() >= 2 {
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

struct ToolRecommendation {
    title: String,
    recurring_problem: String,
    tool_kind: &'static str,
    tool_proposal: String,
    personal_benefit: String,
    product_potential: String,
    why_worth_solving: String,
    what_remains_uncertain: String,
    why_not_worth_building: String,
}

fn recommend_for_style_instruction(pattern: &PatternRecord) -> Option<ToolRecommendation> {
    if pattern.observation_type != "repeated_style_instruction" {
        return None;
    }
    let (title, rule_desc, benefit) = match pattern.category.as_str() {
        "prefer_concise_output" => (
            "Add Concise Response Rule (CLAUDE.md / GEMINI.md)".to_string(),
            "Add a standing instruction in `~/.claude/CLAUDE.md`, `~/.gemini/GEMINI.md`, or `AGENTS.md`: 'Keep responses concise and direct; avoid verbose explanations unless asked.'".to_string(),
            "Stops you from repeatedly typing 'be concise / kısa cevap ver' in new sessions.".to_string(),
        ),
        "prefer_code_only" => (
            "Add Code-First Output Rule (CLAUDE.md / GEMINI.md)".to_string(),
            "Add a standing rule in your global agent instructions requesting minimal prose and direct code/diff output by default.".to_string(),
            "Eliminates repeated prompts asking agents to skip long explanations.".to_string(),
        ),
        "restrict_unrelated_edits" => (
            "Add Strict Edit-Scope Guardrail Rule (CLAUDE.md / GEMINI.md)".to_string(),
            "Add a standing rule instructing agents to touch only files directly required for the task and avoid unrequested refactors.".to_string(),
            "Prevents unintended collateral edits and reduces manual diff cleanup.".to_string(),
        ),
        "prefer_ask_before_edit" => (
            "Add Plan-Before-Edit Rule (CLAUDE.md / GEMINI.md)".to_string(),
            "Add a standing rule instructing agents to outline a short plan and confirm before editing files on non-trivial changes.".to_string(),
            "Reduces rework from agents jumping into the wrong implementation.".to_string(),
        ),
        "prefer_turkish_response" => (
            "Add Language Preference Rule (CLAUDE.md / GEMINI.md)".to_string(),
            "Add a standing language preference rule ('Respond in Turkish unless code/docs require English') to your global agent config.".to_string(),
            "Removes the need to repeat your preferred response language every session.".to_string(),
        ),
        _ => return None,
    };

    Some(ToolRecommendation {
        title,
        recurring_problem: format!(
            "You repeatedly gave the same agent behavior instruction ('{}') across {} session(s) and {} day(s).",
            pattern.category, pattern.distinct_sessions, pattern.distinct_days
        ),
        tool_kind: "agent_rule",
        tool_proposal: rule_desc,
        personal_benefit: benefit,
        product_potential: "Personal configuration improvement only — no separate software product needed.".to_string(),
        why_worth_solving: "A one-time rule addition in CLAUDE.md / GEMINI.md / AGENTS.md permanently removes a recurring prompt chore.".to_string(),
        what_remains_uncertain: "You may want this rule globally or only for specific repositories or providers.".to_string(),
        why_not_worth_building: "This does not require building a new tool or plugin — a 2-line rule file update is enough.".to_string(),
    })
}

fn recommend_for_edit_thrash(pattern: &PatternRecord) -> Option<ToolRecommendation> {
    if pattern.observation_type != "edit_thrash_loop" {
        return None;
    }
    let multi_proj = pattern.affected_project_count >= 2;
    let product_note = if multi_proj {
        format!(
            "Observed across {} projects; once stabilized with a plugin/skill, check whether a reusable regression-guard CLI helps other teams.",
            pattern.affected_project_count
        )
    } else {
        "Start by installing a verification plugin/skill in this workflow before considering a standalone tool.".to_string()
    };

    if pattern.category == "ui_design_thrash" {
        return Some(ToolRecommendation {
            title: "UI Stability Guardrail (Browser Plugin + Verification SKILL.md)".to_string(),
            recurring_problem: format!(
                "Repeated UI design edit-and-regression loops ('ui_design_thrash') occurred across {} session(s): multiple edits followed by correction/revert prompts.",
                pattern.distinct_sessions
            ),
            tool_kind: "plugin_or_skill",
            tool_proposal: "Follow the Solution Ladder before coding a new tool: (1) Consider installing an official browser verification plugin/MCP (e.g., Chrome DevTools MCP or Playwright), (2) add a `ui-verify` SKILL.md requiring incremental checkpoints and viewport screenshot checks before making further edits.".to_string(),
            personal_benefit: "Breaks the 'edit UI -> break layout -> undo/redo' cycle by forcing small verified steps.".to_string(),
            product_potential: product_note,
            why_worth_solving: "Preventing repeated layout regressions saves far more time than fixing broken designs across multi-turn chats.".to_string(),
            what_remains_uncertain: "Raw CSS/JSX diffs and screenshots are never stored; exact root cause (design system drift vs responsive layout) is unknown.".to_string(),
            why_not_worth_building: "Adding a strict `ui-verify` SKILL.md and using an existing Playwright/Chrome DevTools plugin may solve this without writing a custom product.".to_string(),
        });
    }

    Some(ToolRecommendation {
        title: format!(
            "Checkpoint & Scope Guardrail for {}",
            pattern.category.replace([':', '_'], " ")
        ),
        recurring_problem: format!(
            "Repeated multi-edit thrashing and correction cycles ('{}') occurred across {} session(s).",
            pattern.category, pattern.distinct_sessions
        ),
        tool_kind: "reusable_skill",
        tool_proposal: "Add a reusable `SKILL.md` enforcing smaller scoped edits, git checkpoints before major changes, and running deterministic checks after every edit.".to_string(),
        personal_benefit: "Reduces 'break -> revert -> redo' loops and keeps agent edits stable.".to_string(),
        product_potential: product_note,
        why_worth_solving: "Enforcing incremental verified edits stops cascading regressions early.".to_string(),
        what_remains_uncertain: "Raw code diffs are not stored; unclear whether thrashing stems from ambiguous requirements or missing automated tests.".to_string(),
        why_not_worth_building: "A project rules update plus smaller prompt scopes may eliminate the thrashing immediately.".to_string(),
    })
}

fn recommend_for_semantic_category(pattern: &PatternRecord) -> Option<ToolRecommendation> {
    if let Some(style_rec) = recommend_for_style_instruction(pattern) {
        return Some(style_rec);
    }
    if let Some(thrash_rec) = recommend_for_edit_thrash(pattern) {
        return Some(thrash_rec);
    }
    let cat = pattern.category.as_str();
    let multi_proj = pattern.affected_project_count >= 2;
    let product_note = if multi_proj {
        format!(
            "Observed across {} projects; if a personal helper proves reliable, it could be packaged as an open-source or standalone developer tool.",
            pattern.affected_project_count
        )
    } else {
        "Currently observed in 1 project; start as a personal tool or project skill before evaluating wider product demand.".to_string()
    };

    if cat.contains("ui_layout") || cat == "ui_edit_verify_loop" {
        return Some(ToolRecommendation {
            title: "UI Change & Layout Verification (Plugin / Skill / Helper)".to_string(),
            recurring_problem: format!(
                "Repeated UI editing and manual visual/layout verification ('{}') appeared across multiple sessions.",
                cat
            ),
            tool_kind: "plugin_or_skill",
            tool_proposal: "Step 1: Evaluate installing an official browser plugin/MCP (e.g., Chrome DevTools or Playwright) plus a reusable `SKILL.md` for post-edit viewport checks. Step 2: If gaps remain across projects, package a small local UI Regression Verification CLI.".to_string(),
            personal_benefit: "Replaces repeated manual screen inspection and re-prompting after frontend changes.".to_string(),
            product_potential: product_note,
            why_worth_solving: "Automated post-edit UI verification catches regressions immediately without manual visual checks on every turn.".to_string(),
            what_remains_uncertain: "Raw prompts and screenshots are not stored; it is unknown whether checks target static CSS, responsive breakpoints, or stateful flows.".to_string(),
            why_not_worth_building: "An existing Playwright/Chrome DevTools plugin or Storybook visual test script may already cover 80% of this need.".to_string(),
        });
    }

    if cat.contains("api_docs") || cat == "api_doc_sync_loop" {
        return Some(ToolRecommendation {
            title: "API Docs & Request Example Generator".to_string(),
            recurring_problem: format!(
                "Repeated API documentation or request-example tasks ('{}') recurred across sessions.",
                cat
            ),
            tool_kind: "cli_tool",
            tool_proposal: "Create a small CLI or reusable `SKILL.md` that inspects route definitions/OpenAPI specs, flags undocumented endpoints, and generates curl/request examples automatically.".to_string(),
            personal_benefit: "Eliminates repetitive manual prompting to keep API docs and examples synced with code changes.".to_string(),
            product_potential: product_note,
            why_worth_solving: "Deterministic spec-to-doc generation is faster and more consistent than re-explaining endpoint conventions to agents.".to_string(),
            what_remains_uncertain: "Raw endpoint schemas are not stored; exact API frameworks (REST, GraphQL, OpenAPI) vary across repos.".to_string(),
            why_not_worth_building: "Framework-native OpenAPI generators (e.g. FastAPI, utoipa, Swagger) might already solve this with minor setup.".to_string(),
        });
    }

    if cat.contains("integration_tests") || cat.contains("unit_tests") || cat == "edit_test_fix_loop" {
        return Some(ToolRecommendation {
            title: "Automated Test Scaffolding & Failure Triage Helper".to_string(),
            recurring_problem: format!(
                "Repeated test creation or edit-test-fix cycles ('{}') recurred across sessions.",
                cat
            ),
            tool_kind: "reusable_skill",
            tool_proposal: "Create a reusable agent `SKILL.md` + local test runner wrapper that standardizes fixtures, isolates failing test output cleanly, and runs targeted pre-commit test checks.".to_string(),
            personal_benefit: "Shortens edit-test-fix loops and reduces repetitive agent instructions for test setup.".to_string(),
            product_potential: product_note,
            why_worth_solving: "Structured test harnesses and compact failure summaries help coding agents converge in fewer iterations.".to_string(),
            what_remains_uncertain: "Exact assertion failures and flaky vs deterministic test ratios are not persisted.".to_string(),
            why_not_worth_building: "Normal test-driven development naturally creates test cycles; fix flaky tests first before adding new tooling.".to_string(),
        });
    }

    if cat.contains("local_env")
        || cat.contains("dependency_conflict")
        || cat == "env_dependency_troubleshoot_loop"
    {
        return Some(ToolRecommendation {
            title: "Local Environment & Dependency Preflight Checker".to_string(),
            recurring_problem: format!(
                "Repeated local environment configuration or dependency conflicts ('{}') recurred across sessions.",
                cat
            ),
            tool_kind: "cli_tool",
            tool_proposal: "Build a deterministic `env-doctor` CLI / preflight script that validates required env vars, ports, toolchains, and lockfile consistency before coding agents run commands.".to_string(),
            personal_benefit: "Stops wasting agent turns diagnosing missing env vars, port collisions, or toolchain mismatches.".to_string(),
            product_potential: product_note,
            why_worth_solving: "A fast preflight check surfaces broken local prerequisites in milliseconds instead of multi-turn debugging.".to_string(),
            what_remains_uncertain: "Exact packages, env keys, and OS specifics are intentionally discarded for privacy.".to_string(),
            why_not_worth_building: "A project-level `Makefile`/`justfile` or `.env.example` check may be sufficient.".to_string(),
        });
    }

    if cat.contains("data_pipeline") {
        return Some(ToolRecommendation {
            title: "Reusable Data Collection & Validation Pipeline".to_string(),
            recurring_problem: format!(
                "Repeated data collection or ingestion tasks ('{}') appeared across sessions.",
                cat
            ),
            tool_kind: "mini_project",
            tool_proposal: "Build a modular local data ingestion + schema validation utility (connectors, retries, clean exports) so you stop rebuilding ad-hoc collection scripts per project.".to_string(),
            personal_benefit: "Turns one-off scraping/ingestion prompts into a repeatable, testable pipeline.".to_string(),
            product_potential: product_note,
            why_worth_solving: "Consistent schema checks and retry logic prevent brittle ad-hoc data scripts.".to_string(),
            what_remains_uncertain: "Source formats and rate-limit constraints are not stored in Tracepoint.".to_string(),
            why_not_worth_building: "Existing ETL/CLI tools (dlt, DuckDB, jq) may already fit with a small wrapper script.".to_string(),
        });
    }

    if cat.contains("ci_deploy") {
        return Some(ToolRecommendation {
            title: "Deployment & CI Preflight Automation".to_string(),
            recurring_problem: format!(
                "Repeated deployment or CI troubleshooting ('{}') recurred across sessions.",
                cat
            ),
            tool_kind: "automation_script",
            tool_proposal: "Create a local CI/deploy preflight script + reusable `SKILL.md` that validates builds, containers, and deployment manifests before pushing.".to_string(),
            personal_benefit: "Catches build/deploy configuration issues locally before slow remote CI round-trips.".to_string(),
            product_potential: product_note,
            why_worth_solving: "Local preflight validation dramatically shortens deployment feedback loops.".to_string(),
            what_remains_uncertain: "Target cloud/CI providers and exact failure logs are not persisted.".to_string(),
            why_not_worth_building: "Standard CI templates or `act`/local Docker checks might already cover this.".to_string(),
        });
    }

    None
}

/// Recommendation for an observed action sequence, or a command whose first
/// attempt keeps failing.
fn recommend_for_workflow(pattern: &PatternRecord, workflow: &WorkflowEvidence) -> ToolRecommendation {
    let steps = workflow.actions.join(" → ");
    let trouble = (workflow.trouble_rate * 100.0).round();
    let product_potential =
        "Personal workflow evidence only; nothing here shows that others need it.".to_string();
    if pattern.observation_type == "first_attempt_failure" {
        return ToolRecommendation {
            title: format!("Get `{}` right the first time", steps),
            recurring_problem: format!(
                "The first `{}` failed in {:.0}% of the {} session(s) that ran it.",
                steps, trouble, workflow.sessions
            ),
            tool_kind: "reusable_skill",
            tool_proposal: format!(
                "Find out what the first `{}` gets wrong, then write the working invocation and its precondition into a short skill or rule.",
                steps
            ),
            personal_benefit: "Removes a failed step that agents rediscover in new sessions.".to_string(),
            product_potential,
            why_worth_solving: "The same command keeps failing on first use, so the fix is not being remembered between sessions.".to_string(),
            what_remains_uncertain: "Arguments and error text are not stored. A shell line reports one exit status, attributed here to its last action.".to_string(),
            why_not_worth_building: "The failure may be expected, such as deleting something that is already gone.".to_string(),
        };
    }
    ToolRecommendation {
        title: format!("Skill for {}", steps),
        recurring_problem: format!(
            "The actions {} were run together in {} session(s); {:.0}% of runs had a failed step.",
            steps, workflow.sessions, trouble
        ),
        tool_kind: "reusable_skill",
        tool_proposal: format!("Write a skill that carries out {} with this project's exact commands and checks.", steps),
        personal_benefit: "Agents follow the known procedure instead of working it out again.".to_string(),
        product_potential,
        why_worth_solving: "The same sequence of commands recurs across sessions.".to_string(),
        what_remains_uncertain: "Arguments, script names and the reason for each run are not stored.".to_string(),
        why_not_worth_building: "If runs rarely fail and need no explanation, a skill adds upkeep and saves little.".to_string(),
    }
}

/// The name a skill must have for `tracepoint impact` to recognize it.
pub fn skill_name_for(opportunity_id: &str) -> String {
    opportunity_id.replacen("opp_", "tp-", 1)
}

fn build_opportunity_narrative(
    pattern: &PatternRecord,
    workflow: Option<&WorkflowEvidence>,
) -> (String, String, OpportunityEvidence) {
    let mined = workflow.map(|w| recommend_for_workflow(pattern, w));
    let rec = mined.or_else(|| recommend_for_semantic_category(pattern)).unwrap_or_else(|| {
        let human_cat = pattern.category.replace([':', '_'], " ");
        let multi_proj = pattern.affected_project_count >= 2;
        let product_note = if multi_proj {
            format!(
                "Appears across {} projects; validate whether other developers share this workflow gap before treating it as a standalone product.",
                pattern.affected_project_count
            )
        } else {
            "Observed in 1 project so far; treat primarily as a personal workflow improvement first.".to_string()
        };

        match pattern.observation_type.as_str() {
            "repeated_failure" => ToolRecommendation {
                title: format!("Preflight / Guardrail Tool for {}", human_cat),
                recurring_problem: format!(
                    "Repeated tool or command failures in '{}' occurred across multiple sessions and days.",
                    pattern.category
                ),
                tool_kind: "cli_tool",
                tool_proposal: format!(
                    "Build a small local preflight check or wrapper script for '{}' that validates inputs/environment and reports actionable diagnostics early.",
                    human_cat
                ),
                personal_benefit: "Reduces repeated broken runs and cuts down trial-and-error cycles during development.".to_string(),
                product_potential: product_note,
                why_worth_solving: format!(
                    "Automating pre-flight checks or clearer diagnostics around '{}' prevents repeated broken iterations.",
                    pattern.category
                ),
                what_remains_uncertain: "Raw command arguments and stack traces are intentionally not stored; failures may stem from distinct root causes.".to_string(),
                why_not_worth_building: "This may be a temporary project configuration issue or normal test-driven iteration.".to_string(),
            },
            "retry_loop" => ToolRecommendation {
                title: format!("Retry-Loop Eliminator for {}", human_cat),
                recurring_problem: format!(
                    "Repeated post-failure retry loops around '{}' were inferred within short session windows.",
                    pattern.category
                ),
                tool_kind: "automation_script",
                tool_proposal: format!(
                    "Create a deterministic validation helper or agent rule for '{}' so errors surface cleanly on the first run.",
                    human_cat
                ),
                personal_benefit: "Saves developer time and agent turns spent repeating the same failing command.".to_string(),
                product_potential: product_note,
                why_worth_solving: format!(
                    "Reducing trial-and-error cycles on '{}' speeds up iterative debugging.",
                    pattern.category
                ),
                what_remains_uncertain: "Retry loops are inferred from timing and failure sequences; exact intent is unknown.".to_string(),
                why_not_worth_building: "Iterative retries can be normal exploratory coding; existing linters or flags might already solve it.".to_string(),
            },
            "repeated_correction" => ToolRecommendation {
                title: format!("Reusable Skill / Ruleset for {}", human_cat),
                recurring_problem: format!(
                    "Repeated correction-signaled follow-up prompts around '{}' occurred across sessions.",
                    pattern.category
                ),
                tool_kind: "reusable_skill",
                tool_proposal: format!(
                    "Author a focused `SKILL.md` or project rules file encoding your exact conventions and acceptance checks for '{}'.",
                    human_cat
                ),
                personal_benefit: "Stops repeating the same corrective instructions to Claude/Codex/Gemini across sessions.".to_string(),
                product_potential: product_note,
                why_worth_solving: "Codifying recurring constraints into a reusable skill improves first-try agent accuracy.".to_string(),
                what_remains_uncertain: "Prompt text is never stored; the exact constraint being corrected is unknown.".to_string(),
                why_not_worth_building: "A two-line addition to your project README or rules file may be enough.".to_string(),
            },
            "possible_workaround" => ToolRecommendation {
                title: format!("Tool Workflow Bridge ({})", human_cat),
                recurring_problem: format!(
                    "Tool failures followed by switching to a fallback tool ('{}') recurred across sessions.",
                    pattern.category
                ),
                tool_kind: "mcp_tool",
                tool_proposal: format!(
                    "Create a small local CLI or MCP helper that handles the '{}' operation reliably without manual fallback steps.",
                    human_cat
                ),
                personal_benefit: "Removes awkward multi-step workarounds when a primary tool fails.".to_string(),
                product_potential: product_note,
                why_worth_solving: "Eliminating recurring tool fallbacks keeps coding sessions smoother.".to_string(),
                what_remains_uncertain: "Workarounds are inferred from tool-switching sequences without reading tool payloads.".to_string(),
                why_not_worth_building: "An upstream CLI/IDE update or permission tweak may resolve the primary tool failure.".to_string(),
            },
            _ => ToolRecommendation {
                title: format!("Workflow Automation for {}", human_cat),
                recurring_problem: format!(
                    "The workflow '{}' recurred repeatedly across {} session(s) and {} project(s).",
                    pattern.category, pattern.distinct_sessions, pattern.affected_project_count
                ),
                tool_kind: "reusable_skill",
                tool_proposal: format!(
                    "Package '{}' into a reusable CLI helper, template, or `SKILL.md` so future projects start from a proven workflow.",
                    human_cat
                ),
                personal_benefit: "Eliminates repetitive manual setup and accelerates recurring development tasks.".to_string(),
                product_potential: product_note,
                why_worth_solving: "Automating frequently repeated workflows frees time for core product work.".to_string(),
                what_remains_uncertain: "Because raw inputs are discarded, boilerplate vs unique work ratio is unknown.".to_string(),
                why_not_worth_building: "A personal habit does not always justify maintaining a separate tool.".to_string(),
            },
        }
    });

    let scope_note = if pattern.affected_project_count >= 2 {
        format!(
            "Observed across {} projects and {} provider(s) (scope: '{}').",
            pattern.affected_project_count,
            pattern.providers.len(),
            pattern.scope_classification
        )
    } else {
        format!(
            "Observed in {} project across {} provider(s) (scope: '{}').",
            pattern.affected_project_count,
            pattern.providers.len(),
            pattern.scope_classification
        )
    };

    let description = format!("{} {}", rec.recurring_problem, scope_note);
    let supporting_evidence = OpportunityEvidence {
        recurring_problem: rec.recurring_problem,
        observation_count: pattern.observation_count,
        session_count: pattern.distinct_sessions,
        day_count: pattern.distinct_days,
        project_count: pattern.affected_project_count,
        supporting_evidence: format!(
            "{} Pattern ID: {} (basis: {}).",
            pattern.evidence_summary, pattern.id, pattern.basis
        ),
        why_worth_solving: rec.why_worth_solving,
        what_remains_uncertain: rec.what_remains_uncertain,
        why_not_worth_building: rec.why_not_worth_building,
        market_demand_notice: MARKET_DEMAND_NOTICE.to_string(),
        recommended_tool_kind: rec.tool_kind.to_string(),
        recommended_tool_proposal: rec.tool_proposal,
        personal_workflow_benefit: rec.personal_benefit,
        product_potential: rec.product_potential,
        workflow: workflow.cloned(),
    };

    (rec.title, description, supporting_evidence)
}

/// Renders a privacy-safe, agent-ready Markdown build brief (`tracepoint blueprint <id>`)
/// that the user can hand directly to Claude Code, Codex, Gemini CLI, or Antigravity
/// to implement the recommended tool, skill, or automation.
pub fn render_tool_blueprint(opp: &OpportunityRecord) -> String {
    let ev = &opp.supporting_evidence;
    let tool_kind = if ev.recommended_tool_kind.is_empty() {
        "cli_tool"
    } else {
        ev.recommended_tool_kind.as_str()
    };
    let tool_proposal = if ev.recommended_tool_proposal.is_empty() {
        ev.why_worth_solving.as_str()
    } else {
        ev.recommended_tool_proposal.as_str()
    };
    let personal_benefit = if ev.personal_workflow_benefit.is_empty() {
        ev.why_worth_solving.as_str()
    } else {
        ev.personal_workflow_benefit.as_str()
    };
    let product_potential = if ev.product_potential.is_empty() {
        "Validate personal usefulness first before evaluating broader product demand."
    } else {
        ev.product_potential.as_str()
    };

    let mut md = String::new();
    let _ = writeln!(md, "# Tracepoint Tool Blueprint: {}\n", opp.title);
    let _ = writeln!(md, "- **Opportunity ID:** `{}`", opp.id);
    let _ = writeln!(md, "- **Current status:** `{}`", opp.status);
    let _ = writeln!(md, "- **Confidence:** `{}`", opp.confidence);
    let _ = writeln!(md, "- **Recommended artifact type:** `{}`", tool_kind);
    let _ = writeln!(
        md,
        "- **Evidence summary:** {} observation(s) across {} session(s), {} day(s), and {} project(s)\n",
        ev.observation_count, ev.session_count, ev.day_count, ev.project_count
    );

    let _ = writeln!(md, "## 1. Observed Workflow Problem\n");
    let _ = writeln!(md, "{}\n", ev.recurring_problem);
    let _ = writeln!(md, "**Supporting evidence:** {}\n", ev.supporting_evidence);

    let _ = writeln!(md, "## 2. Recommended Solution to Build\n");
    let _ = writeln!(md, "{}\n", tool_proposal);
    let _ = writeln!(md, "- **Primary goal (speed up your own workflow):** {}", personal_benefit);
    let _ = writeln!(md, "- **Secondary / optional product path:** {}", product_potential);
    let _ = writeln!(
        md,
        "- **Market demand status:** *{}*\n",
        ev.market_demand_notice
    );

    if let Some(workflow) = &ev.workflow {
        render_workflow_plan(&mut md, opp, workflow);
        return md;
    }

    let _ = writeln!(md, "## 3. Ready-to-Use Action Plan (Solution Ladder)\n");
    match tool_kind {
        "agent_rule" => {
            let _ = writeln!(
                md,
                "This pattern is best solved with a **persistent agent rule** (no new code or plugin needed). Review and append the snippet below to `~/.claude/CLAUDE.md`, `~/.gemini/GEMINI.md`, or your repo's `AGENTS.md`:\n"
            );
            let _ = writeln!(md, "```markdown");
            let _ = writeln!(md, "## Workflow Preference (Recommended by Tracepoint `{}`)", opp.id);
            let _ = writeln!(md, "- {}", tool_proposal);
            let _ = writeln!(md, "```\n");
        }
        "plugin_or_skill" | "reusable_skill" => {
            let _ = writeln!(
                md,
                "Follow the Solution Ladder before writing a custom tool: check existing verified plugins/MCPs first, and install a focused `SKILL.md` for your coding agents.\n"
            );
            let _ = writeln!(md, "### Draft `SKILL.md` Starter\n");
            let _ = writeln!(md, "```markdown");
            let _ = writeln!(md, "---");
            let _ = writeln!(md, "name: {}", opp.id.replace('_', "-"));
            let _ = writeln!(md, "description: Guardrail skill addressing '{}' based on recurring local evidence.", opp.title);
            let _ = writeln!(md, "---\n");
            let _ = writeln!(md, "# {}\n", opp.title);
            let _ = writeln!(md, "## Rules");
            let _ = writeln!(md, "1. Make small, isolated edits and verify after each step before moving to the next change.");
            let _ = writeln!(md, "2. Do not modify unrelated files or layouts without explicit approval.");
            let _ = writeln!(md, "3. Run deterministic checks (tests / visual browser verification / diff inspection) before concluding.");
            let _ = writeln!(md, "```\n");
            let _ = writeln!(
                md,
                "*(Optional: Review trusted ecosystem plugins/MCPs such as Playwright, Chrome DevTools, or Postman manually—Tracepoint never downloads or installs third-party plugins automatically.)*\n"
            );
        }
        _ => {
            let _ = writeln!(
                md,
                "Hand this brief to Claude Code, OpenAI Codex, Gemini CLI, or Antigravity after confirming the exact local project details:\n"
            );
            let _ = writeln!(md, "1. Confirm the specific repository/files and failure mode with the developer first (Tracepoint intentionally does not store raw prompts or source code).");
            let _ = writeln!(md, "2. Build the smallest working `{}` that removes the manual/repeated step cleanly.", tool_kind);
            let _ = writeln!(md, "3. Add deterministic local tests and a clear `--dry-run` or verification mode.");
            let _ = writeln!(md, "4. Measure over the next 1–2 weeks via `tracepoint report weekly` whether this friction drops.\n");
        }
    }

    let _ = writeln!(md, "## 4. Open Questions & Guardrails\n");
    let _ = writeln!(md, "- **What remains unknown:** {}", ev.what_remains_uncertain);
    let _ = writeln!(md, "- **When NOT to build:** {}", ev.why_not_worth_building);
    let _ = writeln!(
        md,
        "- **Privacy note:** This brief was generated purely from sanitized local metadata; zero raw prompts, code, or credentials are included.\n"
    );

    md
}

/// The part of a blueprint that rests on observed steps. It states only what was
/// seen and leaves the exact commands to the agent, which can read the project.
fn render_workflow_plan(md: &mut String, opp: &OpportunityRecord, workflow: &WorkflowEvidence) {
    let ev = &opp.supporting_evidence;
    let skill = skill_name_for(&opp.id);
    let _ = writeln!(md, "## 3. Observed Steps\n");
    let _ = writeln!(md, "- **Actions:** `{}`", workflow.actions.join("` → `"));
    let _ = writeln!(md, "- **Sessions:** {}", workflow.sessions);
    let _ = writeln!(
        md,
        "- **{}:** {:.0}%",
        if workflow.actions.len() == 1 {
            "Sessions whose first attempt failed"
        } else {
            "Runs with a failed step"
        },
        workflow.trouble_rate * 100.0
    );
    for variant in &workflow.variants {
        let _ = writeln!(md, "- **Seen in this order:** {}", variant.join(" → "));
    }
    let _ = writeln!(md, "\n## 4. Build It\n");
    let _ = writeln!(md, "1. Ask the developer which project and task this is, and read the project's scripts and docs until the real procedure is known. Tracepoint stores no commands, arguments or script names.");
    let _ = writeln!(md, "2. Once the developer approves, record how the workflow goes today. Do this before the skill exists:\n\n   ```bash\n   tracepoint opportunities adopt {}\n   ```\n", opp.id);
    let _ = writeln!(md, "3. Write a skill named exactly `{}`; Tracepoint recognizes it by that name. For Claude Code that is `.claude/skills/{}/SKILL.md`:\n", skill, skill);
    let _ = writeln!(md, "   ```markdown\n   ---\n   name: {}\n   description: <when to use it, in the words the developer uses when asking for this task>\n   ---\n\n   <the steps in order, with exact commands, the directory to run them from and how to tell each one worked>\n   <what to do when a step fails>\n   <a final check that proves the workflow succeeded>\n   ```\n", skill);
    let _ = writeln!(md, "4. After a week or two of normal work, check the effect with `tracepoint impact`.\n");
    let _ = writeln!(md, "## 5. Open Questions & Guardrails\n");
    let _ = writeln!(md, "- **What remains unknown:** {}", ev.what_remains_uncertain);
    let _ = writeln!(md, "- **When NOT to build:** {}", ev.why_not_worth_building);
}
