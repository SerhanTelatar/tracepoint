//! End to end: an observed workflow is suggested, adopted, given a skill, and
//! measured, through the real Claude Code adapter and CLI.

use chrono::{DateTime, Duration, Utc};
use serde_json::json;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;
use tracepoint::database::Database;
use tracepoint::ingestion::persist_event_envelope;
use tracepoint::providers::registry::ProviderRegistry;

fn tracepoint(home: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_tracepoint"))
        .args(args)
        .env("TRACEPOINT_HOME", home)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{:?}: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// A session that deploys, with `detours` file reads in between.
fn deploy_session(db: &mut Database, id: &str, start: DateTime<Utc>, detours: usize, skill: Option<&str>) {
    let registry = ProviderRegistry::new();
    let adapter = registry.find("claude-code").unwrap();
    let mut calls = vec![json!({"hook_event_name": "UserPromptSubmit", "prompt": "ship it"})];
    let tool = |name: &str, input: serde_json::Value| {
        json!({"hook_event_name": "PostToolUse", "tool_name": name, "tool_input": input})
    };
    if let Some(name) = skill {
        calls.push(tool("Skill", json!({"skill": name})));
    }
    calls.push(tool("Bash", json!({"command": "cd api && docker build -t acme-api ."})));
    for i in 0..detours {
        calls.push(tool("Read", json!({"file_path": format!("/w/{}.ts", i)})));
    }
    calls.push(tool("Bash", json!({"command": "cd api && docker push acme-api"})));
    calls.push(tool("Bash", json!({"command": "gcloud run deploy acme-api"})));
    for (i, call) in calls.iter_mut().enumerate() {
        call["session_id"] = json!(id);
        call["cwd"] = json!("/w/api");
        call["tool_use_id"] = json!(format!("{}-{}", id, i));
        let mut env = adapter.parse_event(&call.to_string(), None, "salt").unwrap();
        env.timestamp = (start + Duration::seconds(i as i64 * 30)).to_rfc3339();
        persist_event_envelope(db, env).unwrap();
    }
}

#[test]
fn a_recurring_workflow_is_suggested_adopted_and_measured() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let db_path = home.join("tracepoint.db");
    let now = Utc::now();
    tracepoint(&home, &["init"]);
    {
        let mut db = Database::open(&db_path).unwrap();
        for i in 0..6 {
            let start = now - Duration::days(1 + i % 3) - Duration::hours(i);
            deploy_session(&mut db, &format!("before-{}", i), start, 10, None);
        }
    }
    tracepoint(&home, &["analyze"]);
    let id = {
        let db = Database::open(&db_path).unwrap();
        let opps = db.list_opportunities(None).unwrap();
        let found = opps.iter().find(|o| o.supporting_evidence.workflow.is_some());
        let found = found.unwrap_or_else(|| panic!("no workflow opportunity: {:?}", opps));
        let workflow = found.supporting_evidence.workflow.as_ref().unwrap();
        assert_eq!(workflow.actions, ["docker_build", "docker_push", "gcloud_run_deploy"]);
        assert_eq!(workflow.sessions, 6);
        found.id.clone()
    };
    let skill = id.replace("opp_", "tp-");

    let blueprint = tracepoint(&home, &["blueprint", &id]);
    assert!(blueprint.contains("`docker_build` → `docker_push` → `gcloud_run_deploy`"));
    assert!(blueprint.contains(&skill));
    assert!(!blueprint.contains("acme"));

    assert!(tracepoint(&home, &["impact"]).contains("Nothing adopted yet"));
    assert!(tracepoint(&home, &["opportunities", "adopt", &id]).contains("baseline of 6 run(s)"));
    let early = tracepoint(&home, &["impact"]);
    assert!(early.contains("Verdict: insufficient"));
    assert!(early.contains("Advice:  Wait."));

    {
        let mut db = Database::open(&db_path).unwrap();
        for i in 0..5 {
            let start = Utc::now() + Duration::minutes(10 * (i + 1));
            deploy_session(&mut db, &format!("after-{}", i), start, 0, Some(&skill));
        }
        // The events behind the baseline expire; the stored baseline must not.
        db.connection()
            .execute("DELETE FROM events WHERE timestamp < ?1", [now.to_rfc3339()])
            .unwrap();
    }
    let impact = tracepoint(&home, &["impact", &id]);
    assert!(impact.contains("Verdict: helps"), "{}", impact);
    assert!(impact.contains("5 run(s) | median 3 steps"), "{}", impact);
    assert!(impact.contains("6 run(s) | median 13 steps"), "{}", impact);

    assert!(impact.contains("Advice:  Keep the skill."), "{}", impact);
    assert!(!impact.contains("If you remove it"), "{}", impact);

    let report = tracepoint(&home, &["report", "weekly"]);
    assert!(report.contains("### Adopted Skills"), "{}", report);
    assert!(report.contains("**Advice:** Keep the skill."), "{}", report);
    // An adopted workflow is no longer proposed as something to build.
    assert!(!report.contains(&format!("tracepoint blueprint {}", id)), "{}", report);

    // Adopting again must not replace the baseline with later runs.
    assert!(tracepoint(&home, &["opportunities", "adopt", &id]).contains("original baseline is kept"));
    assert!(tracepoint(&home, &["opportunities", "--status", "adopted"]).contains(&id));

    // A removed skill is no longer tracked.
    tracepoint(&home, &["opportunities", "dismiss", &id]);
    assert!(tracepoint(&home, &["impact"]).contains("Nothing adopted yet"));
    assert!(!tracepoint(&home, &["report", "weekly"]).contains("Adopted Skills"));
}
