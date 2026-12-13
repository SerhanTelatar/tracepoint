//! End-to-end tests for deterministic friction detection, pattern aggregation,
//! opportunity thresholds, dismissal handling, retention policies, and weekly
//! Markdown report generation.

use chrono::{Duration, TimeZone, Utc};
use serde_json::json;
use tracepoint::analysis::run_full_analysis;
use tracepoint::config::AppConfig;
use tracepoint::database::models::{EventRecord, OpportunityStatus, SessionRecord};
use tracepoint::database::Database;
use tracepoint::opportunities::MARKET_DEMAND_NOTICE;
use tracepoint::reports::generate_weekly_report;
use tracepoint::retention::run_cleanup;

fn seed_realistic_week(db: &mut Database, now: chrono::DateTime<Utc>) {
    // 5 sessions across 3 days and 2 distinct projects encountering recurring
    // dependency_or_module_error on `package_manager` + retry loops + fallback workarounds.
    let specs = [
        ("sess_1", "proj_alpha", "claude", 5, 10),
        ("sess_2", "proj_alpha", "claude", 4, 11),
        ("sess_3", "proj_beta", "gemini", 3, 14),
        ("sess_4", "proj_beta", "claude", 2, 9),
        ("sess_5", "proj_alpha", "gemini", 1, 16),
    ];

    for (idx, (sid, pid, prov, days_ago, hour)) in specs.iter().enumerate() {
        let base_ts = now - Duration::days(*days_ago) + Duration::hours(*hour - 12);
        let session = SessionRecord::minimal(
            (*sid).to_string(),
            (*prov).to_string(),
            (*pid).to_string(),
            base_ts.to_rfc3339(),
            Some((base_ts + Duration::minutes(15)).to_rfc3339()),
            Some("exit".to_string()),
            "{}".to_string(),
        );

        // 1. Prompt submitted (dependency_management)
        db.record_event_with_session(
            &session,
            &EventRecord::minimal(
                format!("evt_{}_p1", idx),
                (*sid).to_string(),
                (*prov).to_string(),
                "prompt_submitted".to_string(),
                (base_ts + Duration::seconds(5)).to_rfc3339(),
                None,
                Some("success".to_string()),
                json!({
                    "task_category": "dependency_management",
                    "correction_signal": "none"
                })
                .to_string(),
            ),
        )
        .unwrap();

        // 2. Repeated tool failures + retry loop (3 attempts within 90s)
        for attempt in 0..3 {
            let is_last = attempt == 2;
            db.record_event_with_session(
                &session,
                &EventRecord::minimal(
                    format!("evt_{}_t{}", idx, attempt),
                    (*sid).to_string(),
                    (*prov).to_string(),
                    if is_last {
                        "tool_succeeded".to_string()
                    } else {
                        "tool_failed".to_string()
                    },
                    (base_ts + Duration::seconds(20 + attempt * 25)).to_rfc3339(),
                    Some("shell_execution".to_string()),
                    Some(if is_last { "success" } else { "failure" }.to_string()),
                    json!({
                        "command_family": "package_manager",
                        "error_class": "dependency_or_module_error"
                    })
                    .to_string(),
                ),
            )
            .unwrap();
        }

        // 3. Correction prompt after failure
        db.record_event_with_session(
            &session,
            &EventRecord::minimal(
                format!("evt_{}_p2", idx),
                (*sid).to_string(),
                (*prov).to_string(),
                "prompt_submitted".to_string(),
                (base_ts + Duration::seconds(110)).to_rfc3339(),
                None,
                Some("success".to_string()),
                json!({
                    "task_category": "dependency_management",
                    "correction_signal": "retry_after_failure"
                })
                .to_string(),
            ),
        )
        .unwrap();
    }

    // Add one isolated single-session incident (should be classified as noise!).
    let iso_ts = now - Duration::days(1);
    let iso_session = SessionRecord::minimal(
        "sess_isolated".to_string(),
        "claude-code".to_string(),
        "proj_gamma".to_string(),
        iso_ts.to_rfc3339(),
        None,
        None,
        "{}".to_string(),
    );
    db.record_event_with_session(
        &iso_session,
        &EventRecord::minimal(
            "evt_isolated_fail".to_string(),
            "sess_isolated".to_string(),
            "claude-code".to_string(),
            "tool_failed".to_string(),
            (iso_ts + Duration::seconds(10)).to_rfc3339(),
            Some("browser_interaction".to_string()),
            Some("failure".to_string()),
            json!({"error_class": "network_or_timeout_error"}).to_string(),
        ),
    )
    .unwrap();
}

#[test]
fn analysis_detects_patterns_opportunities_dismissal_and_weekly_report() {
    let mut db = Database::open_in_memory().unwrap();
    let config = AppConfig::default();
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 15, 0, 0).unwrap();

    seed_realistic_week(&mut db, now);

    let summary = run_full_analysis(&mut db, &config).unwrap();
    assert!(summary.observations_upserted >= 15);
    assert!(summary.patterns_upserted >= 4);
    assert!(summary.opportunities_evaluated >= 2);

    // Non-noise patterns must include repeated_failure and retry_loop with cross-project scope.
    let active_patterns = db.list_patterns(false).unwrap();
    assert!(active_patterns.iter().any(|p| {
        p.observation_type == "repeated_failure"
            && p.affected_project_count == 2
            && p.scope_classification == "market_opportunity_hypothesis"
    }));
    assert!(active_patterns
        .iter()
        .any(|p| p.observation_type == "retry_loop" && p.basis == "inferred"));

    // Isolated incident must be flagged as noise.
    let all_patterns = db.list_patterns(true).unwrap();
    let isolated = all_patterns
        .iter()
        .find(|p| p.category.contains("browser_interaction"))
        .expect("isolated pattern should exist when include_noise=true");
    assert!(isolated.is_noise);

    // Opportunity must include mandatory market demand disclaimer and all required fields.
    let opps = db.list_opportunities(None).unwrap();
    assert!(!opps.is_empty());
    let first_opp = &opps[0];
    assert_eq!(
        first_opp.supporting_evidence.market_demand_notice,
        MARKET_DEMAND_NOTICE
    );
    assert!(first_opp.supporting_evidence.observation_count >= 5);
    assert!(first_opp.supporting_evidence.session_count >= 3);
    assert!(first_opp.supporting_evidence.project_count >= 2);
    assert!(!first_opp.supporting_evidence.why_not_worth_building.is_empty());

    // Dismissing an opportunity keeps it dismissed on subsequent analysis runs without materially new evidence.
    let updated = db
        .update_opportunity_status(
            &first_opp.id,
            OpportunityStatus::Dismissed,
            &now.to_rfc3339(),
        )
        .unwrap();
    assert!(updated);
    run_full_analysis(&mut db, &config).unwrap();
    let reloaded = db.get_opportunity(&first_opp.id).unwrap().unwrap();
    assert_eq!(reloaded.status, "dismissed");

    // Weekly Markdown report includes all 6 required sections and caps opportunities at <= 3.
    let report = generate_weekly_report(&db, &config, now, 7).unwrap();
    assert!(report.contains("# Tracepoint Weekly Report"));
    assert!(report.contains("## 1. Activity Overview"));
    assert!(report.contains("## 2. Recurring Friction"));
    assert!(report.contains("## 3. Recurring Workflows"));
    assert!(report.contains("## 4. Potential Opportunities"));
    assert!(report.contains("## 5. Things to Ignore"));
    assert!(report.contains("## 6. Recommended Focus"));
    assert!(report.contains(MARKET_DEMAND_NOTICE));
    assert!(report.contains("browser_interaction")); // Listed in Things to Ignore
}

#[test]
fn repeated_successful_tool_calls_are_not_mislabeled_as_retry_loops() {
    let mut db = Database::open_in_memory().unwrap();
    let config = AppConfig::default();
    let base = Utc.with_ymd_and_hms(2026, 12, 12, 12, 0, 0).unwrap();
    let session = SessionRecord::minimal(
        "sess_normal".to_string(),
        "claude-code".to_string(),
        "proj_normal".to_string(),
        base.to_rfc3339(),
        None,
        None,
        "{}".to_string(),
    );

    // 6 consecutive successful file reads within 30s — normal behavior, NOT a retry loop!
    for i in 0..6 {
        db.record_event_with_session(
            &session,
            &EventRecord::minimal(
                format!("evt_read_{}", i),
                "sess_normal".to_string(),
                "claude-code".to_string(),
                "tool_succeeded".to_string(),
                (base + Duration::seconds(i * 5)).to_rfc3339(),
                Some("file_read".to_string()),
                Some("success".to_string()),
                json!({"file_group": "rust"}).to_string(),
            ),
        )
        .unwrap();
    }

    run_full_analysis(&mut db, &config).unwrap();
    let observations = db.list_observations(None).unwrap();
    assert!(
        !observations.iter().any(|o| o.observation_type == "retry_loop"),
        "Successful repeated tool calls must not be labeled as retry loops"
    );
}

#[test]
fn retention_cleanup_enforces_30d_events_90d_observations_and_retains_patterns() {
    let mut db = Database::open_in_memory().unwrap();
    let config = AppConfig::default();
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 12, 0, 0).unwrap();

    // Seed old data (100 days ago) and recent data (5 days ago).
    let old_ts = now - Duration::days(100);
    let mid_ts = now - Duration::days(45);
    let recent_ts = now - Duration::days(5);

    for (sid, ts) in [
        ("sess_old", old_ts),
        ("sess_mid", mid_ts),
        ("sess_recent", recent_ts),
    ] {
        let sess = SessionRecord::minimal(
            sid.to_string(),
            "claude-code".to_string(),
            "proj_ret".to_string(),
            ts.to_rfc3339(),
            None,
            None,
            "{}".to_string(),
        );
        db.record_event_with_session(
            &sess,
            &EventRecord::minimal(
                format!("evt_{}", sid),
                sid.to_string(),
                "claude-code".to_string(),
                "tool_failed".to_string(),
                ts.to_rfc3339(),
                Some("test_execution".to_string()),
                Some("failure".to_string()),
                json!({"command_family": "cargo_test", "error_class": "test_failure"})
                    .to_string(),
            ),
        )
        .unwrap();
    }

    run_full_analysis(&mut db, &config).unwrap();
    assert_eq!(db.list_events(None).unwrap().len(), 3);
    assert_eq!(db.list_observations(None).unwrap().len(), 3);
    assert_eq!(db.list_patterns(true).unwrap().len(), 1);

    // Dry run reports exact counts without deleting anything.
    let dry = run_cleanup(&mut db, &config.retention, now, true).unwrap();
    assert_eq!(dry.events_removed, 2); // 100d and 45d > 30d
    assert_eq!(dry.observations_removed, 1); // 100d > 90d, 45d kept
    assert_eq!(db.list_events(None).unwrap().len(), 3);

    // Real cleanup deletes expired events & observations while retaining patterns!
    let real = run_cleanup(&mut db, &config.retention, now, false).unwrap();
    assert_eq!(real.events_removed, 2);
    assert_eq!(real.observations_removed, 1);
    assert_eq!(real.orphaned_sessions_removed, 1); // sess_old has neither events nor observations left
    assert_eq!(real.patterns_retained, 1);
    assert_eq!(db.list_events(None).unwrap().len(), 1);
    assert_eq!(db.list_observations(None).unwrap().len(), 2);
}
