//! Provider integration tests covering verified Claude Code and Gemini CLI
//! schemas, optional/unexpected fields, malformed JSON, stdout contracts, and
//! fail-open resilience.

use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;
use tracepoint::database::models::ProviderKind;
use tracepoint::database::Database;
use tracepoint::ingestion::ingest_payload_into_db;

fn run_ingest_bin(home: &std::path::Path, provider: &str, event: &str, stdin_body: &str) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_tracepoint"))
        .args(["ingest", provider, "--event", event, "--managed-by", "tracepoint"])
        .env("TRACEPOINT_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_body.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn claude_all_supported_events_and_empty_stdout_contract() {
    let tmp = TempDir::new().unwrap();
    let cases = [
        ("SessionStart", include_str!("fixtures/claude_session_start.json")),
        ("UserPromptSubmit", include_str!("fixtures/claude_user_prompt.json")),
        (
            "PreToolUse",
            r#"{"session_id":"claude-sess-001","cwd":"/tmp/demo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"toolu_99","tool_input":{"command":"cargo check"}}"#,
        ),
        ("PostToolUse", include_str!("fixtures/claude_post_tool_use.json")),
        ("PostToolUseFailure", include_str!("fixtures/claude_post_tool_use_failure.json")),
        (
            "Stop",
            r#"{"session_id":"claude-sess-001","cwd":"/tmp/demo","hook_event_name":"Stop","stop_hook_active":false}"#,
        ),
        ("StopFailure", include_str!("fixtures/claude_stop_failure.json")),
        (
            "SessionEnd",
            r#"{"session_id":"claude-sess-001","cwd":"/tmp/demo","hook_event_name":"SessionEnd","reason":"logout"}"#,
        ),
    ];

    for (ev_name, payload) in cases {
        let out = run_ingest_bin(tmp.path(), "claude", ev_name, payload);
        assert!(out.status.success(), "Claude event {} must exit 0", ev_name);
        assert!(
            out.stdout.is_empty(),
            "Claude event {} must emit empty stdout, got: {:?}",
            ev_name,
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let db = Database::open(&tmp.path().join("tracepoint.db")).unwrap();
    let events = db.list_events(None).unwrap();
    assert_eq!(events.len(), 8);
    let sessions = db.list_sessions(None).unwrap();
    assert_eq!(sessions.len(), 1);
    assert!(sessions[0].ended_at.is_some());
    assert_eq!(sessions[0].end_reason.as_deref(), Some("logout"));
}

#[test]
fn gemini_all_supported_events_and_json_stdout_contract() {
    let tmp = TempDir::new().unwrap();
    let cases = [
        (
            "SessionStart",
            r#"{"session_id":"gem-1","cwd":"/tmp/proj","hook_event_name":"SessionStart","timestamp":"2026-12-10T10:00:00Z","source":"startup"}"#,
        ),
        ("BeforeAgent", include_str!("fixtures/gemini_before_agent.json")),
        (
            "BeforeTool",
            r#"{"session_id":"gem-1","cwd":"/tmp/proj","hook_event_name":"BeforeTool","timestamp":"2026-12-10T10:01:00Z","tool_name":"mcp_github_list_issues","tool_input":{"repo":"demo"},"mcp_context":{"server_name":"github"}}"#,
        ),
        (
            "AfterTool",
            r#"{"session_id":"gem-1","cwd":"/tmp/proj","hook_event_name":"AfterTool","timestamp":"2026-12-10T10:01:05Z","tool_name":"read_file","tool_input":{"file_path":"/tmp/proj/src/lib.rs"},"tool_response":{"llmContent":"fn main(){}","returnDisplay":"ok"}}"#,
        ),
        ("AfterTool", include_str!("fixtures/gemini_after_tool_error.json")),
        ("AfterAgent", include_str!("fixtures/gemini_after_agent.json")),
        (
            "SessionEnd",
            r#"{"session_id":"gem-1","cwd":"/tmp/proj","hook_event_name":"SessionEnd","timestamp":"2026-12-10T10:20:00Z","reason":"exit"}"#,
        ),
    ];

    for (ev_name, payload) in cases {
        let out = run_ingest_bin(tmp.path(), "gemini", ev_name, payload);
        assert!(out.status.success(), "Gemini event {} must exit 0", ev_name);
        let stdout_str = String::from_utf8_lossy(&out.stdout);
        let parsed: serde_json::Value = serde_json::from_str(stdout_str.trim()).unwrap_or_else(|e| {
            panic!(
                "Gemini event {} must output valid JSON on stdout, got {:?} ({})",
                ev_name, stdout_str, e
            )
        });
        assert_eq!(parsed, serde_json::json!({}));
    }

    let db = Database::open(&tmp.path().join("tracepoint.db")).unwrap();
    let events = db.list_events(None).unwrap();
    assert_eq!(events.len(), 7);
    assert!(events.iter().any(|e| e.event_type == "tool_failed"));
    assert!(events.iter().any(|e| e.tool_category.as_deref() == Some("mcp_execution")));
}

#[test]
fn missing_optional_and_unexpected_fields_are_handled_safely() {
    let mut db = Database::open_in_memory().unwrap();
    let minimal_with_extra = r#"{
        "hook_event_name": "PostToolUse",
        "unexpected_nested": {"foo": [1, 2, 3]},
        "future_flag": true
    }"#;
    let rec = ingest_payload_into_db(
        &mut db,
        ProviderKind::Claude,
        minimal_with_extra,
        None,
        "salt",
    )
    .unwrap();
    assert_eq!(rec.event_type, "tool_succeeded");
    assert_eq!(rec.tool_category.as_deref(), Some("other"));
}

#[test]
fn malformed_json_and_unwritable_db_fail_open() {
    let tmp = TempDir::new().unwrap();

    // Malformed JSON for Claude -> exit 0, empty stdout
    let out_claude = run_ingest_bin(tmp.path(), "claude", "PostToolUse", "{not valid json");
    assert!(out_claude.status.success());
    assert!(out_claude.stdout.is_empty());

    // Malformed JSON for Gemini -> exit 0, valid `{}` JSON stdout
    let out_gemini = run_ingest_bin(tmp.path(), "gemini", "AfterTool", "{broken");
    assert!(out_gemini.status.success());
    assert_eq!(String::from_utf8_lossy(&out_gemini.stdout).trim(), "{}");

    // Unwritable / invalid DB path (a directory used as DB file) -> still exit 0!
    let blocker_dir = tmp.path().join("not_a_db_file");
    std::fs::create_dir_all(&blocker_dir).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_tracepoint"))
        .args(["ingest", "gemini", "--event", "SessionStart"])
        .env("TRACEPOINT_HOME", tmp.path())
        .env("TRACEPOINT_DB", &blocker_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"session_id":"s1","hook_event_name":"SessionStart"}"#)
        .unwrap();
    let out_blocked = child.wait_with_output().unwrap();
    assert!(
        out_blocked.status.success(),
        "Hook ingestion must fail-open even when DB cannot be opened"
    );
    assert_eq!(String::from_utf8_lossy(&out_blocked.stdout).trim(), "{}");
}
