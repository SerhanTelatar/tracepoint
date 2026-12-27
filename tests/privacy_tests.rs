//! Privacy tests verifying that raw prompts, responses, source code, tool I/O,
//! secrets, credentials, and raw filesystem paths are NEVER persisted or leaked.

use std::process::{Command, Stdio};
use tempfile::TempDir;
use tracepoint::database::models::ProviderKind;
use tracepoint::database::Database;
use tracepoint::ingestion::ingest_payload_into_db;
use tracepoint::privacy::{contains_sensitive_material, sanitize_metadata_map};

fn dump_all_database_text(db: &Database) -> String {
    let conn = db.connection();
    let mut dump = String::new();
    for query in [
        "SELECT id || ' ' || provider || ' ' || project_id || ' ' || metadata_json FROM sessions",
        "SELECT id || ' ' || session_id || ' ' || event_type || ' ' || COALESCE(tool_category,'') || ' ' || COALESCE(status,'') || ' ' || metadata_json FROM events",
        "SELECT id || ' ' || observation_type || ' ' || category || ' ' || fingerprint || ' ' || summary FROM observations",
        "SELECT id || ' ' || category || ' ' || evidence_summary FROM patterns",
        "SELECT id || ' ' || title || ' ' || description || ' ' || supporting_evidence FROM opportunities",
    ] {
        let mut stmt = conn.prepare(query).unwrap();
        let rows = stmt.query_map([], |r| r.get::<_, String>(0)).unwrap();
        for row in rows {
            dump.push_str(&row.unwrap());
            dump.push('\n');
        }
    }
    dump
}

#[test]
fn raw_prompts_responses_code_secrets_and_paths_are_never_persisted() {
    let mut db = Database::open_in_memory().unwrap();
    let salt = "test-local-salt-1234";

    let claude_fixtures = [
        include_str!("fixtures/claude_session_start.json"),
        include_str!("fixtures/claude_user_prompt.json"),
        include_str!("fixtures/claude_post_tool_use_failure.json"),
        include_str!("fixtures/claude_post_tool_use.json"),
        include_str!("fixtures/claude_stop_failure.json"),
    ];
    for payload in claude_fixtures {
        ingest_payload_into_db(&mut db, ProviderKind::Claude, payload, None, salt).unwrap();
    }

    let gemini_fixtures = [
        include_str!("fixtures/gemini_before_agent.json"),
        include_str!("fixtures/gemini_after_tool_error.json"),
        include_str!("fixtures/gemini_after_agent.json"),
    ];
    for payload in gemini_fixtures {
        ingest_payload_into_db(&mut db, ProviderKind::Gemini, payload, None, salt).unwrap();
    }

    let config = tracepoint::config::AppConfig::default();
    tracepoint::analysis::run_full_analysis(&mut db, &config).unwrap();

    let all_stored = dump_all_database_text(&db);

    let forbidden_substrings = [
        "sk-proj-SUPERSECRET",
        "sk-live-secret999999999",
        "hunter2",
        "postgres://admin",
        "eyJhbGciOiJIUzI1NiJ9",
        "TOP_SECRET_CODE",
        "COMPLETE_SOURCE_CODE_NEVER_PERSIST",
        "SENSITIVE_ASSISTANT_RESPONSE",
        "MySecretPass999",
        "AIzaSyD-1234567890",
        "RAW_LLM_TOOL_OUTPUT",
        "RAW_USER_PROMPT_NEVER_STORE",
        "FULL_GEMINI_ASSISTANT_RESPONSE",
        "/Users/alice/work/secret-client-repo",
        "/Users/alice/work/another-private-app",
        "transcript.jsonl",
        "transcript.json",
        "org_secret_123",
        "test_oauth.py",
        "auth.rs",
        "migrations.rs",
    ];

    for forbidden in forbidden_substrings {
        assert!(
            !all_stored.contains(forbidden),
            "PRIVACY VIOLATION: forbidden substring '{}' found in SQLite contents:\n{}",
            forbidden,
            all_stored
        );
    }

    // Verify every stored event metadata passes sensitivity scanner.
    let events = db.list_events(None).unwrap();
    assert_eq!(events.len(), 8);
    for ev in &events {
        assert!(
            !contains_sensitive_material(&ev.metadata_json),
            "Event metadata flagged by privacy scanner: {}",
            ev.metadata_json
        );
    }
}

#[test]
fn metadata_guard_rejects_unknown_keys_secrets_and_long_values() {
    let mut map = serde_json::Map::new();
    map.insert("task_category".into(), serde_json::json!("debugging"));
    map.insert("prompt".into(), serde_json::json!("my raw prompt"));
    map.insert("tool_input".into(), serde_json::json!({"command": "echo hi"}));
    map.insert(
        "source".into(),
        serde_json::json!("sk-proj-1234567890abcdef"),
    );
    map.insert(
        "reason".into(),
        serde_json::json!("/Users/bob/private/project"),
    );
    map.insert(
        "error_class".into(),
        serde_json::json!("a".repeat(120)),
    );

    let sanitized = sanitize_metadata_map(map);
    assert_eq!(sanitized.len(), 1);
    assert_eq!(sanitized.get("task_category").unwrap(), "debugging");
}

#[test]
fn verbose_cli_logs_do_not_leak_sensitive_payload_data() {
    let tmp = TempDir::new().unwrap();
    let payload = include_str!("fixtures/claude_user_prompt.json");

    let mut child = Command::new(env!("CARGO_BIN_EXE_tracepoint"))
        .args(["--verbose", "ingest", "claude", "--event", "UserPromptSubmit"])
        .env("TRACEPOINT_HOME", tmp.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    use std::io::Write;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(payload.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();

    assert!(output.status.success());
    assert!(
        output.stdout.is_empty(),
        "Claude Code stdout must remain completely empty"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("sk-proj-SUPERSECRET"));
    assert!(!stderr.contains("hunter2"));
    assert!(!stderr.contains("/Users/alice"));
}

#[test]
fn shell_commands_leave_only_vocabulary_tokens_behind() {
    let mut db = Database::open_in_memory().unwrap();
    let commands = [
        "cd /Users/alice/acme-client && ./acme-release.sh --token hunter2",
        "npm run acme-internal-job && git push acme-remote acme-branch",
        "gcloud --project acme-prod run deploy acme-api --set-env-vars KEY=hunter2",
        "acmectl rotate sk-live-secret999999999 && python3 acme_job.py",
        "xcrun simctl delete ACME-UDID; cat <<'EOF'\nacme heredoc body\nEOF",
    ];
    for (i, command) in commands.iter().enumerate() {
        for event in ["PreToolUse", "PostToolUseFailure"] {
            let payload = serde_json::json!({
                "session_id": "s1",
                "cwd": "/Users/alice/acme-client",
                "hook_event_name": event,
                "tool_name": "Bash",
                "tool_use_id": format!("t{}", i),
                "tool_input": {"command": command},
                "error": "exit code 1",
            });
            ingest_payload_into_db(&mut db, ProviderKind::Claude, &payload.to_string(), None, "salt")
                .unwrap();
        }
    }
    // A skill that Tracepoint did not issue is a project detail too.
    let skill = serde_json::json!({
        "session_id": "s1", "cwd": "/w", "hook_event_name": "PostToolUse", "tool_name": "Skill",
        "tool_use_id": "t-skill", "tool_input": {"skill": "acme-ship"},
    });
    ingest_payload_into_db(&mut db, ProviderKind::Claude, &skill.to_string(), None, "salt").unwrap();
    tracepoint::analysis::run_full_analysis(&mut db, &tracepoint::config::AppConfig::default())
        .unwrap();

    let stored = dump_all_database_text(&db).to_lowercase();
    for forbidden in ["acme", "hunter2", "alice", "sk-live", "udid", "heredoc"] {
        assert!(!stored.contains(forbidden), "'{}' leaked:\n{}", forbidden, stored);
    }
    assert!(stored.contains("gcloud_run_deploy"));
    assert!(stored.contains("xcrun_simctl_delete"));
}
