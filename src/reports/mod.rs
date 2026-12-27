//! Weekly Markdown report generation with cross-provider attribution and comparison.

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{AppConfig, TracepointPaths};
use crate::database::models::{OpportunityRecord, PatternRecord};
use crate::database::Database;
use crate::opportunities::{list_visible_opportunities, measure_adopted, MARKET_DEMAND_NOTICE};
use crate::patterns::aggregate_patterns;

#[derive(Debug, Clone)]
pub struct GeneratedReport {
    pub markdown: String,
    pub saved_path: Option<PathBuf>,
}

/// Generates a Markdown report covering `[now - days, now]`.
pub fn generate_weekly_report(
    db: &Database,
    config: &AppConfig,
    now: DateTime<Utc>,
    days: i64,
) -> Result<String> {
    let window_start = now - Duration::days(days);
    let since_str = window_start.to_rfc3339();

    let sessions = db.list_sessions(Some(&since_str))?;
    let events = db.list_events(Some(&since_str))?;
    let all_patterns = db.list_patterns(true)?;
    let opportunities = list_visible_opportunities(db, &config.opportunities, None)?;

    let active_projects: BTreeSet<&str> = sessions
        .iter()
        .map(|s| s.project_id.as_str())
        .filter(|p| *p != "proj_unknown")
        .collect();

    let mut provider_events: BTreeMap<&str, usize> = BTreeMap::new();
    let mut provider_failures: BTreeMap<&str, usize> = BTreeMap::new();
    let mut provider_sessions: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut provider_hosts: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for s in &sessions {
        provider_sessions
            .entry(s.provider.as_str())
            .or_default()
            .insert(s.id.as_str());
        if let Some(ref host) = s.host_application {
            provider_hosts
                .entry(s.provider.as_str())
                .or_default()
                .insert(host.as_str());
        }
    }
    for ev in &events {
        *provider_events.entry(ev.provider.as_str()).or_default() += 1;
        if ev.event_type == "tool_failed" || ev.event_type == "turn_failed" {
            *provider_failures.entry(ev.provider.as_str()).or_default() += 1;
        }
    }

    let window = patterns_in_window(db, config, &all_patterns, &since_str, &now.to_rfc3339())?;
    let window_patterns: Vec<&PatternRecord> = window.iter().collect();
    let window_sessions: BTreeMap<&str, usize> = window
        .iter()
        .map(|p| (p.id.as_str(), p.distinct_sessions))
        .collect();
    let sessions_in_window = |opp: &OpportunityRecord| -> usize {
        opp.related_pattern_ids
            .iter()
            .filter_map(|id| window_sessions.get(id.as_str()))
            .sum()
    };

    let friction_patterns: Vec<&PatternRecord> = window_patterns
        .iter()
        .copied()
        .filter(|p| {
            !p.is_noise
                && matches!(
                    p.observation_type.as_str(),
                    "repeated_failure"
                        | "retry_loop"
                        | "repeated_correction"
                        | "possible_workaround"
                        | "api_turn_failure"
                        | "edit_thrash_loop"
                        | "first_attempt_failure"
                )
        })
        .collect();

    let workflow_patterns: Vec<&PatternRecord> = window_patterns
        .iter()
        .copied()
        .filter(|p| {
            !p.is_noise
                && matches!(
                    p.observation_type.as_str(),
                    "recurring_workflow"
                        | "action_workflow"
                        | "recurring_task_intent"
                        | "workflow_sequence"
                        | "repeated_style_instruction"
                )
        })
        .collect();

    let cross_provider_patterns: Vec<&PatternRecord> = window_patterns
        .iter()
        .copied()
        .filter(|p| !p.is_noise && p.providers.len() >= 2)
        .collect();

    let noise_patterns: Vec<&PatternRecord> = window_patterns
        .iter()
        .copied()
        .filter(|p| p.is_noise)
        .collect();

    let active_opportunities: Vec<&OpportunityRecord> = opportunities
        .iter()
        // An adopted workflow already has its skill; its effect is reported instead.
        .filter(|o| {
            !matches!(o.status.as_str(), "dismissed" | "adopted") && sessions_in_window(o) > 0
        })
        .take(3)
        .collect();

    let mut md = String::new();
    let _ = writeln!(md, "# Tracepoint Weekly Report\n");
    let _ = writeln!(
        md,
        "**Window:** {} to {} ({} days)  ",
        window_start.format("%Y-%m-%d"),
        now.format("%Y-%m-%d"),
        days
    );
    let _ = writeln!(
        md,
        "**Generated:** {} UTC  ",
        now.format("%Y-%m-%d %H:%M")
    );
    let _ = writeln!(
        md,
        "**Measurement note:** Only hook- and plugin-emitted lifecycle/tool metadata are recorded. Different providers expose different event depths; missing signals are treated as unknown, never manufactured.\n"
    );

    // 1. Activity Overview & Provider Comparison
    let _ = writeln!(md, "## 1. Activity Overview\n");
    let _ = writeln!(
        md,
        "- **Active sessions (directly observed):** {}",
        sessions.len()
    );
    let _ = writeln!(
        md,
        "- **Projects observed (hashed IDs):** {}",
        active_projects.len()
    );
    let _ = writeln!(
        md,
        "- **Events collected (directly observed):** {}",
        events.len()
    );

    let mut all_providers: BTreeSet<&str> = BTreeSet::new();
    all_providers.extend(provider_events.keys().copied());
    all_providers.extend(provider_sessions.keys().copied());

    if all_providers.is_empty() {
        let _ = writeln!(md, "- **Provider breakdown:** No events recorded in this window.\n");
    } else {
        let _ = writeln!(md, "- **Active providers:** {}\n", all_providers.len());
        let _ = writeln!(md, "| Provider | Sessions | Events | Observed Failures | Host Environments |");
        let _ = writeln!(md, "|---|---:|---:|---:|---|");
        for prov in all_providers {
            let s_cnt = provider_sessions.get(prov).map(|s| s.len()).unwrap_or(0);
            let e_cnt = provider_events.get(prov).copied().unwrap_or(0);
            let f_cnt = provider_failures.get(prov).copied().unwrap_or(0);
            let hosts = provider_hosts
                .get(prov)
                .map(|set| set.iter().copied().collect::<Vec<_>>().join(", "))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "standalone".to_string());
            let _ = writeln!(
                md,
                "| `{}` | {} | {} | {} | {} |",
                prov, s_cnt, e_cnt, f_cnt, hosts
            );
        }
        let _ = writeln!(md);
    }

    // 2. Recurring Friction
    let _ = writeln!(md, "## 2. Recurring Friction\n");
    if friction_patterns.is_empty() {
        let _ = writeln!(
            md,
            "Insufficient evidence of recurring friction in this window (no non-noise repeated failures, retry loops, repeated corrections, or workarounds observed).\n"
        );
    } else {
        for pat in friction_patterns.iter().take(8) {
            let _ = writeln!(
                md,
                "- **{}** (`{}` | scope: `{}` | confidence: `{}` | basis: `{}`)",
                humanize_pattern_title(pat),
                pat.observation_type,
                pat.scope_classification,
                pat.confidence,
                pat.basis
            );
            let _ = writeln!(md, "  - **Evidence:** {}", pat.evidence_summary);
            if !pat.provider_counts.is_empty() {
                let _ = writeln!(
                    md,
                    "  - **Provider attribution:** {}",
                    format_provider_counts(&pat.provider_counts)
                );
            }
        }
        let _ = writeln!(md);
    }

    // 3. Recurring Workflows & Cross-Provider Patterns
    let _ = writeln!(md, "## 3. Recurring Workflows\n");
    if !cross_provider_patterns.is_empty() {
        let _ = writeln!(md, "### Cross-Provider Patterns\n");
        for pat in cross_provider_patterns.iter().take(5) {
            let _ = writeln!(
                md,
                "- **{}** (`{}` | {} observations across {} providers, {} sessions, {} projects)",
                humanize_pattern_title(pat),
                pat.scope_classification,
                pat.observation_count,
                pat.providers.len(),
                pat.distinct_sessions,
                pat.affected_project_count
            );
            let _ = writeln!(
                md,
                "  - **By provider:** {}",
                format_provider_counts(&pat.provider_counts)
            );
        }
        let _ = writeln!(md);
    }

    if workflow_patterns.is_empty() {
        let _ = writeln!(
            md,
            "No non-routine recurring workflows met multi-session recurrence criteria in this window.\n"
        );
    } else {
        for pat in workflow_patterns.iter().take(8) {
            let cross_note = if pat.affected_project_count >= 2 {
                format!("cross-project across {} projects", pat.affected_project_count)
            } else {
                "single-project".to_string()
            };
            let _ = writeln!(
                md,
                "- **{}** (`{}` | {} | confidence: `{}` | basis: `{}`)",
                pat.category, pat.scope_classification, cross_note, pat.confidence, pat.basis
            );
            let _ = writeln!(md, "  - **Evidence:** {}", pat.evidence_summary);
        }
        let _ = writeln!(md);
    }

    // 4. Recommended Tools & Potential Opportunities (at most 3)
    let _ = writeln!(md, "## 4. Potential Opportunities & Recommended Tools\n");
    if active_opportunities.is_empty() {
        let _ = writeln!(
            md,
            "No patterns currently meet the evidence thresholds for a tool or opportunity recommendation. Continue collecting workflow observations before drawing conclusions.\n"
        );
    } else {
        for (idx, opp) in active_opportunities.iter().enumerate() {
            let ev = &opp.supporting_evidence;
            let _ = writeln!(
                md,
                "### {}. {} (`{}` — status: `{}`)\n",
                idx + 1,
                opp.title,
                opp.id,
                opp.status
            );
            let _ = writeln!(md, "- **Problem:** {}", ev.recurring_problem);
            if !ev.recommended_tool_proposal.is_empty() {
                let kind = if ev.recommended_tool_kind.is_empty() {
                    "tool"
                } else {
                    ev.recommended_tool_kind.as_str()
                };
                let _ = writeln!(
                    md,
                    "- **Recommended tool (`{}`):** {}",
                    kind, ev.recommended_tool_proposal
                );
            }
            if !ev.personal_workflow_benefit.is_empty() {
                let _ = writeln!(
                    md,
                    "- **Workflow speedup:** {}",
                    ev.personal_workflow_benefit
                );
            }
            let _ = writeln!(md, "- **Supporting evidence (all time):** {}", ev.supporting_evidence);
            let _ = writeln!(
                md,
                "- **Frequency:** {} session(s) in this window; all time: {} observation(s) across {} session(s), {} day(s), and {} project(s)",
                sessions_in_window(opp), ev.observation_count, ev.session_count, ev.day_count, ev.project_count
            );
            let _ = writeln!(md, "- **Confidence:** {}", opp.confidence);
            let _ = writeln!(md, "- **Why it might matter:** {}", ev.why_worth_solving);
            let _ = writeln!(md, "- **What is still unknown:** {}", ev.what_remains_uncertain);
            let _ = writeln!(
                md,
                "- **Why it might not be worth building:** {}",
                ev.why_not_worth_building
            );
            let _ = writeln!(
                md,
                "- **External market demand:** unvalidated — *{}*",
                MARKET_DEMAND_NOTICE
            );
            let _ = writeln!(
                md,
                "- **Next step to build with your agent:** `tracepoint blueprint {}`\n",
                opp.id
            );
        }
    }

    let adopted = measure_adopted(db)?;
    if !adopted.is_empty() {
        let _ = writeln!(md, "### Adopted Skills\n");
        for (adoption, impact) in &adopted {
            let _ = writeln!(
                md,
                "- **`{}`** ({}) — verdict: `{}`",
                adoption.skill_name,
                adoption.actions.join(" → "),
                impact.verdict.as_str()
            );
            let _ = writeln!(md, "  - **Advice:** {}", impact.advice());
            let _ = writeln!(
                md,
                "  - **Evidence:** {} run(s) with the skill, {} without; {} run(s) since adoption did not load it",
                impact.loaded.runs, impact.without.runs, impact.not_loaded
            );
            if impact.may_remove() {
                let _ = writeln!(
                    md,
                    "  - **If you remove it:** `tracepoint opportunities dismiss {}`",
                    adoption.opportunity_id
                );
            }
        }
        let _ = writeln!(
            md,
            "\n*Measured since adoption, not only in this window. This compares observed runs and proves no cause. Details: `tracepoint impact`.*\n"
        );
    }

    // 5. Things to Ignore
    let _ = writeln!(md, "## 5. Things to Ignore\n");
    if noise_patterns.is_empty() {
        let _ = writeln!(
            md,
            "No isolated or routine-noise patterns were filtered out in this window.\n"
        );
    } else {
        for pat in noise_patterns.iter().take(10) {
            let reason = pat
                .noise_reason
                .as_deref()
                .unwrap_or("Insufficient evidence of meaningful recurrence.");
            let _ = writeln!(
                md,
                "- `{}` (`{}` — {} obs / {} session(s)): {}",
                pat.category,
                pat.observation_type,
                pat.observation_count,
                pat.distinct_sessions,
                reason
            );
        }
        let _ = writeln!(md);
    }

    // 6. Recommended Focus (at most 3, evidence-backed only)
    let _ = writeln!(md, "## 6. Recommended Focus\n");
    let priorities = derive_evidence_priorities(&friction_patterns, &active_opportunities);
    if priorities.is_empty() {
        let _ = writeln!(
            md,
            "Insufficient recurring evidence to recommend concrete focus areas yet. Let Tracepoint observe more sessions across multiple days before taking action.\n"
        );
    } else {
        for (idx, item) in priorities.iter().take(3).enumerate() {
            let _ = writeln!(md, "{}. {}", idx + 1, item);
        }
        let _ = writeln!(md);
    }

    Ok(md)
}

/// Recounts patterns from the observations inside the window. Whether a pattern
/// is noise, and how confident Tracepoint is in it, still rests on all evidence.
fn patterns_in_window(
    db: &Database,
    config: &AppConfig,
    all_time: &[PatternRecord],
    since: &str,
    until: &str,
) -> Result<Vec<PatternRecord>> {
    let mut observations = db.list_observations(Some(since))?;
    observations.retain(|o| o.timestamp.as_str() <= until);
    let lifetime: BTreeMap<&str, &PatternRecord> =
        all_time.iter().map(|p| (p.id.as_str(), p)).collect();

    let mut patterns = aggregate_patterns(&observations, &config.opportunities);
    for pattern in &mut patterns {
        let Some(all) = lifetime.get(pattern.id.as_str()) else {
            continue;
        };
        pattern.scope_classification = all.scope_classification.clone();
        pattern.confidence = all.confidence.clone();
        pattern.is_noise = all.is_noise;
        pattern.noise_reason = all.noise_reason.clone();
        pattern.evidence_summary = format!(
            "{} All time: {} session(s) over {} day(s).",
            pattern.evidence_summary, all.distinct_sessions, all.distinct_days
        );
    }
    Ok(patterns)
}

fn format_provider_counts(counts: &BTreeMap<String, usize>) -> String {
    counts
        .iter()
        .map(|(p, c)| format!("`{}`: {}", p, c))
        .collect::<Vec<_>>()
        .join(", ")
}

fn humanize_pattern_title(pat: &PatternRecord) -> String {
    let label = match pat.observation_type.as_str() {
        "repeated_failure" => "Repeated failure",
        "retry_loop" => "Possible retry loop",
        "repeated_correction" => "Repeated correction cycle",
        "possible_workaround" => "Possible fallback workaround",
        "api_turn_failure" => "API / turn failure",
        "edit_thrash_loop" => "Edit-thrash / regression loop",
        "repeated_style_instruction" => "Repeated agent instruction",
        "recurring_task_intent" => "Recurring task intent",
        "workflow_sequence" => "Recurring workflow loop",
        "recurring_workflow" => "Recurring workflow",
        "action_workflow" => "Recurring action sequence",
        "first_attempt_failure" => "First attempt keeps failing",
        _ => "Recurring pattern",
    };
    format!("{}: {}", label, pat.category)
}

fn derive_evidence_priorities(
    friction_patterns: &[&PatternRecord],
    active_opportunities: &[&OpportunityRecord],
) -> Vec<String> {
    let mut priorities = Vec::new();

    for pat in friction_patterns {
        if priorities.len() >= 3 {
            break;
        }
        if pat.observation_count < 3 || pat.distinct_sessions < 2 {
            continue;
        }
        let provider_note = if pat.providers.len() >= 2 {
            format!(" across {} providers ({})", pat.providers.len(), pat.providers.join(", "))
        } else {
            String::new()
        };
        let action = match pat.observation_type.as_str() {
            "repeated_failure" => format!(
                "Investigate recurring `{}` failures ({} observations across {} sessions, {} project(s){}) to determine if a shared root cause or pre-check can prevent them.",
                pat.category, pat.observation_count, pat.distinct_sessions, pat.affected_project_count, provider_note
            ),
            "first_attempt_failure" => format!(
                "Find out why the first `{}` of a session failed in {} session(s){}, and give agents the working invocation.",
                pat.category, pat.distinct_sessions, provider_note
            ),
            "retry_loop" => format!(
                "Examine why `{}` triggered {} inferred retry loops across {} sessions{}; verify whether missing feedback or environment setup causes repeated attempts.",
                pat.category, pat.observation_count, pat.distinct_sessions, provider_note
            ),
            "repeated_correction" => format!(
                "Review project instructions or validation checks for `{}` tasks ({} correction-signaled sessions{}) to reduce repeated corrective turns.",
                pat.category, pat.distinct_sessions, provider_note
            ),
            "possible_workaround" => format!(
                "Inspect the `{}` fallback sequence ({} sessions{}) to confirm whether primary tool configuration or permissions cause avoidable failures.",
                pat.category, pat.distinct_sessions, provider_note
            ),
            "edit_thrash_loop" => format!(
                "Break the recurring `{}` edit-and-regression loop ({} sessions{}) by adding a verification plugin/MCP or incremental checkpoint `SKILL.md`.",
                pat.category, pat.distinct_sessions, provider_note
            ),
            _ => continue,
        };
        priorities.push(action);
    }

    if priorities.len() < 3 {
        for opp in active_opportunities {
            if priorities.len() >= 3 {
                break;
            }
            if opp.status == "suggested" && opp.project_count_at_eval >= 2 {
                priorities.push(format!(
                    "Triage cross-project hypothesis `{}` ({}) — mark as `investigating` or `dismissed` via `tracepoint opportunities` after checking whether it is genuinely worth solving.",
                    opp.id, opp.title
                ));
            }
        }
    }

    priorities
}

/// Saves a generated report to `~/.tracepoint/reports/weekly-YYYY-MM-DD.md` (or custom output path).
pub fn save_report(
    paths: &TracepointPaths,
    markdown: &str,
    now: DateTime<Utc>,
    custom_output: Option<&Path>,
) -> Result<PathBuf> {
    let target = match custom_output {
        Some(p) => {
            if let Some(parent) = p.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            p.to_path_buf()
        }
        None => {
            paths.ensure_dirs()?;
            paths
                .reports_dir
                .join(format!("weekly-{}.md", now.format("%Y-%m-%d")))
        }
    };
    fs::write(&target, markdown)
        .with_context(|| format!("Failed to write report to {}", target.display()))?;
    Ok(target)
}

/// Finds the most recently saved Markdown report in `reports_dir`.
pub fn find_latest_report(paths: &TracepointPaths) -> Result<Option<(PathBuf, String)>> {
    if !paths.reports_dir.exists() {
        return Ok(None);
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&paths.reports_dir)?
        .filter_map(|e| e.ok().map(|entry| entry.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("md"))
        .collect();
    files.sort();
    let Some(latest) = files.pop() else {
        return Ok(None);
    };
    let content = fs::read_to_string(&latest)
        .with_context(|| format!("Failed to read latest report {}", latest.display()))?;
    Ok(Some((latest, content)))
}
