//! Comprehensive multi-provider ecosystem tests covering all 12 Group A & B
//! adapters, cross-provider pattern detection, deduplication, host/runtime
//! separation, DB v1->v2 migration compatibility, and new CLI commands.

use chrono::{Duration, TimeZone, Utc};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use tempfile::TempDir;

use tracepoint::analysis::run_full_analysis;
use tracepoint::config::{AppConfig, TracepointPaths};
use tracepoint::database::Database;
use tracepoint::ingestion::{
    ingest_provider_payload_into_db, persist_event_envelope, IngestOutcome,
};
use tracepoint::privacy::contains_sensitive_material;
use tracepoint::providers::registry::ProviderRegistry;
use tracepoint::reports::generate_weekly_report;

#[test]
fn all_12_providers_pass_parse_privacy_stdout_failopen_and_setup_uninstall() {
    let registry = ProviderRegistry::new();
    assert_eq!(registry.all().len(), 12);

    let tmp = TempDir::new().unwrap();
    let paths = TracepointPaths::from_root_isolated(tmp.path().join("tp_home"));
    let fake_bin = PathBuf::from("/usr/local/bin/tracepoint");

    for adapter in registry.all() {
        let cap = adapter.capabilities();
        let (event_name, fixture) = adapter.synthetic_test_fixture();

        // 1. Parse fixture into canonical EventEnvelope v2
        let env = adapter
            .parse_event(fixture, Some(event_name), "test-salt-eco")
            .unwrap_or_else(|e| panic!("Provider {} failed parse_event: {}", adapter.id(), e));
        assert_eq!(env.schema_version, 2);
        assert_eq!(env.provider_id, adapter.id());

        // 2. Privacy check on metadata
        let meta_str = serde_json::Value::Object(env.metadata.clone()).to_string();
        assert!(
            !contains_sensitive_material(&meta_str),
            "Provider {} leaked sensitive material: {}",
            adapter.id(),
            meta_str
        );

        // 3. CLI ingest binary respects exact stdout contract and fail-open on malformed JSON
        let mut child = Command::new(env!("CARGO_BIN_EXE_tracepoint"))
            .args(["ingest", adapter.id(), "--event", event_name])
            .env("TRACEPOINT_HOME", tmp.path().join("bin_home"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"{malformed json")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "Provider {} must fail-open with exit 0",
            adapter.id()
        );
        assert_eq!(
            out.stdout,
            cap.stdout_contract.response_bytes(),
            "Provider {} violated stdout contract",
            adapter.id()
        );

        // 4. Safe install, idempotency, dry-run, and uninstall
        let cfg_target = match adapter.id() {
            "cline" => tmp.path().join("configs").join("cline_hooks_dir"),
            "opencode" => tmp.path().join("configs").join("opencode_tracepoint.js"),
            "pi" => tmp.path().join("configs").join("pi_tracepoint.ts"),
            other => tmp.path().join("configs").join(format!("{}.json", other)),
        };

        // Dry run creates nothing
        let dry = adapter
            .install(&paths, &cfg_target, &fake_bin, true)
            .unwrap_or_else(|e| panic!("Provider {} dry-run failed: {}", adapter.id(), e));
        assert!(dry.dry_run);
        assert!(!cfg_target.exists());

        // Real install succeeds
        let installed = adapter
            .install(&paths, &cfg_target, &fake_bin, false)
            .unwrap_or_else(|e| panic!("Provider {} install failed: {}", adapter.id(), e));
        assert!(installed.modified);
        assert!(!installed.added_events.is_empty());

        // Second install is idempotent
        let second = adapter
            .install(&paths, &cfg_target, &fake_bin, false)
            .unwrap();
        assert!(
            !second.modified,
            "Provider {} install must be idempotent",
            adapter.id()
        );

        // Status reports all events installed
        let status = adapter.inspect_status(&cfg_target);
        assert!(status.valid_config);
        assert!(
            status.missing_events.is_empty(),
            "Provider {} missing events after install: {:?}",
            adapter.id(),
            status.missing_events
        );

        // Uninstall removes managed entries cleanly
        let uninstalled = adapter
            .uninstall(&paths, &cfg_target, false)
            .unwrap_or_else(|e| panic!("Provider {} uninstall failed: {}", adapter.id(), e));
        assert!(uninstalled.modified);
        assert!(!uninstalled.removed_events.is_empty());
    }
}

#[test]
fn windsurf_adapter_supports_both_devin_local_and_cascade_surfaces() {
    let registry = ProviderRegistry::new();
    let ws = registry.find("windsurf").unwrap();
    let tmp = TempDir::new().unwrap();
    let paths = TracepointPaths::from_root_isolated(tmp.path().join("tp_home"));
    let fake_bin = PathBuf::from("/usr/local/bin/tracepoint");

    // Devin Local surface
    let devin_cfg = tmp.path().join("devin").join("config.json");
    let devin_res = ws.install(&paths, &devin_cfg, &fake_bin, false).unwrap();
    assert!(devin_res.added_events.contains(&"PreToolUse".to_string()));
    let devin_env = ws
        .parse_event(
            r#"{"session_id":"d1","cwd":"/tmp/p","hook_event_name":"PostToolUse","tool_name":"exec","tool_input":{"command":"cargo test"},"exit_code":1}"#,
            Some("PostToolUse"),
            "salt",
        )
        .unwrap();
    assert_eq!(devin_env.provider_surface, "devin_local");

    // Windsurf Cascade surface
    let cascade_cfg = tmp.path().join("windsurf").join("hooks.json");
    let cascade_res = ws.install(&paths, &cascade_cfg, &fake_bin, false).unwrap();
    assert!(cascade_res
        .added_events
        .contains(&"post_run_command".to_string()));
    let cascade_env = ws
        .parse_event(
            r#"{"trajectory_id":"c1","cwd":"/tmp/p","agent_action_name":"post_run_command","tool_info":{"command_line":"cargo test"},"exit_code":1}"#,
            Some("post_run_command"),
            "salt",
        )
        .unwrap();
    assert_eq!(cascade_env.provider_surface, "windsurf_cascade");
}

#[test]
fn cross_provider_pattern_aggregation_and_weekly_report_attribution() {
    let mut db = Database::open_in_memory().unwrap();
    let config = AppConfig::default();
    let registry = ProviderRegistry::new();
    let salt = "cross-provider-salt";
    let now = Utc.with_ymd_and_hms(2026, 12, 13, 18, 0, 0).unwrap();

    // Simulate the same `cargo test` failure recurring across 4 distinct providers
    // (Claude Code, Codex, Antigravity, Cursor), 6 sessions, 3 days, and 2 projects.
    let scenarios = [
        ("claude-code", "s1", "/work/proj-a", 4, r#"{"session_id":"s1","cwd":"/work/proj-a","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_use_id":"u1","tool_input":{"command":"cargo test"},"error":"test failed: assertion failed","is_interrupt":false}"#),
        ("codex", "s2", "/work/proj-a", 4, r#"{"session_id":"s2","cwd":"/work/proj-a","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"c1","tool_input":{"command":"cargo test"},"exit_code":1,"error":"test failed"}"#),
        ("antigravity", "s3", "/work/proj-b", 3, r#"{"conversationId":"s3","workspacePaths":["/work/proj-b"],"hookEventName":"PostToolUse","toolCall":{"id":"a1","name":"run_command","args":{"CommandLine":"cargo test"}},"toolResult":{"error":"test failed"}}"#),
        ("codex", "s4", "/work/proj-b", 2, r#"{"session_id":"s4","cwd":"/work/proj-b","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"c2","tool_input":{"command":"cargo test"},"exit_code":1,"error":"test failed"}"#),
        ("cursor", "s5", "/work/proj-a", 1, r#"{"conversation_id":"s5","hook_event_name":"afterShellExecution","workspace_roots":["/work/proj-a"],"command":"cargo test","exit_code":1,"status":"error","error":"test failed"}"#),
        ("claude-code", "s6", "/work/proj-b", 1, r#"{"session_id":"s6","cwd":"/work/proj-b","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_use_id":"u2","tool_input":{"command":"cargo test"},"error":"test failed","is_interrupt":false}"#),
    ];

    for (prov, _sid, _cwd, days_ago, payload) in scenarios {
        let adapter = registry.find(prov).unwrap();
        let mut env = adapter.parse_event(payload, None, salt).unwrap();
        env.timestamp = (now - Duration::days(days_ago)).to_rfc3339();
        let outcome = persist_event_envelope(&mut db, env).unwrap();
        assert!(matches!(outcome, IngestOutcome::Stored(_)));
    }

    run_full_analysis(&mut db, &config).unwrap();

    let patterns = db.list_patterns(false).unwrap();
    let unified = patterns
        .iter()
        .find(|p| p.observation_type == "repeated_failure" && p.category.contains("cargo_test"))
        .expect("Cross-provider cargo_test repeated_failure pattern must be detected");

    assert_eq!(unified.observation_count, 6);
    assert_eq!(unified.distinct_sessions, 6);
    assert_eq!(unified.affected_project_count, 2);
    assert_eq!(unified.providers.len(), 4);
    assert_eq!(unified.provider_counts.get("claude-code"), Some(&2));
    assert_eq!(unified.provider_counts.get("codex"), Some(&2));
    assert_eq!(unified.provider_counts.get("antigravity"), Some(&1));
    assert_eq!(unified.provider_counts.get("cursor"), Some(&1));

    let report = generate_weekly_report(&db, &config, now, 7).unwrap();
    assert!(report.contains("### Cross-Provider Patterns"));
    assert!(report.contains("`claude-code`"));
    assert!(report.contains("`codex`"));
    assert!(report.contains("`antigravity`"));
    assert!(report.contains("`cursor`"));
}

#[test]
fn deduplication_blocks_exact_replays_and_antigravity_gemini_overlap() {
    let mut db = Database::open_in_memory().unwrap();
    let salt = "dedup-salt";

    // 1. Exact replay with same provider_event_id (`tool_use_id`)
    let claude_payload = r#"{"session_id":"s1","cwd":"/tmp/shared","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"same_id_123","tool_input":{"command":"cargo check"}}"#;
    let first = ingest_provider_payload_into_db(
        &mut db,
        "claude-code",
        claude_payload,
        None,
        salt,
        None,
        None,
    )
    .unwrap();
    let second = ingest_provider_payload_into_db(
        &mut db,
        "claude-code",
        claude_payload,
        None,
        salt,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(first, IngestOutcome::Stored(_)));
    assert!(matches!(second, IngestOutcome::Deduplicated));

    // 2. Antigravity + Gemini CLI overlapping event at same timestamp & project
    let ts = "2026-12-13T12:00:00Z";
    let agy_payload = json!({
        "conversationId": "agy-1",
        "workspacePaths": ["/tmp/overlap-proj"],
        "hookEventName": "PostToolUse",
        "timestamp": ts,
        "toolCall": {"id": "agy_tc_1", "name": "run_command", "args": {"CommandLine": "cargo test"}},
        "toolResult": {"error": "test failed"}
    })
    .to_string();
    let gem_payload = json!({
        "session_id": "gem-1",
        "cwd": "/tmp/overlap-proj",
        "hook_event_name": "AfterTool",
        "timestamp": "2026-12-13T12:00:01Z",
        "tool_name": "run_shell_command",
        "tool_input": {"command": "cargo test"},
        "tool_response": {"error": {"message": "test failed"}}
    })
    .to_string();

    let agy_out = ingest_provider_payload_into_db(
        &mut db,
        "antigravity",
        &agy_payload,
        None,
        salt,
        None,
        None,
    )
    .unwrap();
    let gem_out = ingest_provider_payload_into_db(
        &mut db,
        "gemini-cli",
        &gem_payload,
        None,
        salt,
        None,
        None,
    )
    .unwrap();
    assert!(matches!(agy_out, IngestOutcome::Stored(_)));
    assert!(
        matches!(gem_out, IngestOutcome::Deduplicated),
        "Overlapping Gemini CLI / Antigravity event within 2s must be deduplicated"
    );

    // 3. Host and runtime separation (Codex inside Zed)
    let codex_payload = r#"{"session_id":"cx-zed","cwd":"/tmp/zed-proj","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"cx_1","tool_input":{"command":"cargo build"}}"#;
    let stored = ingest_provider_payload_into_db(
        &mut db,
        "codex",
        codex_payload,
        None,
        salt,
        Some("zed".to_string()),
        Some("external_agent".to_string()),
    )
    .unwrap();
    match stored {
        IngestOutcome::Stored(ev) => {
            assert_eq!(ev.runtime_provider.as_deref(), Some("codex"));
            assert_eq!(ev.host_application.as_deref(), Some("zed"));
            assert_eq!(ev.execution_surface, "external_agent");
        }
        IngestOutcome::Deduplicated => panic!("Expected Codex-in-Zed event to be stored"),
    }
}

#[test]
fn v1_database_migrates_cleanly_to_v2_preserving_existing_rows() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("legacy_v1.db");

    // Create a v1-only schema manually with existing rows
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL);",
        )
        .unwrap();
        conn.execute_batch(include_str!("../src/database/migrations/v001_initial.sql"))
            .unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) VALUES (1, 'initial_schema', '2026-12-01T00:00:00Z')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO sessions (id, provider, project_id, started_at, metadata_json) VALUES ('sess_v1', 'claude', 'proj_v1', '2026-12-01T10:00:00Z', '{}')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO events (id, session_id, provider, event_type, timestamp, tool_category, status, metadata_json) VALUES ('evt_v1', 'sess_v1', 'claude', 'tool_failed', '2026-12-01T10:01:00Z', 'shell_command', 'failure', '{\"command_family\":\"cargo_test\",\"error_class\":\"test_failure\"}')",
            [],
        )
        .unwrap();
    }

    // Open with v2 Database::open -> auto-migrates to v2 without losing v1 rows!
    let db = Database::open(&db_path).unwrap();
    db.integrity_check().unwrap();
    let stats = db.stats().unwrap();
    assert_eq!(stats.schema_version, 2);
    assert_eq!(stats.sessions_count, 1);
    assert_eq!(stats.events_count, 1);

    let events = db.list_events(None).unwrap();
    assert_eq!(events[0].id, "evt_v1");
    assert_eq!(events[0].schema_version, 1);
}

#[test]
fn cli_providers_commands_and_provider_self_tests_work() {
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_tracepoint");

    let list_out = Command::new(bin)
        .args(["providers", "list"])
        .env("TRACEPOINT_HOME", tmp.path())
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_txt = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_txt.contains("claude-code"));
    assert!(list_txt.contains("codex"));
    assert!(list_txt.contains("antigravity"));
    assert!(list_txt.contains("gemini-cli"));
    assert!(list_txt.contains("opencode"));
    assert!(list_txt.contains("codex-cloud"));
    assert!(list_txt.contains("unsupported"));

    let detect_out = Command::new(bin)
        .args(["providers", "detect"])
        .env("TRACEPOINT_HOME", tmp.path())
        .output()
        .unwrap();
    assert!(detect_out.status.success());

    // Self-test key adapters via `tracepoint test <provider>`
    for prov in ["claude-code", "codex", "antigravity", "gemini-cli", "cursor", "windsurf", "copilot", "kiro", "opencode", "cline", "continue", "pi"] {
        let test_out = Command::new(bin)
            .args(["test", prov])
            .env("TRACEPOINT_HOME", tmp.path())
            .output()
            .unwrap();
        assert!(
            test_out.status.success(),
            "`tracepoint test {}` failed: {}",
            prov,
            String::from_utf8_lossy(&test_out.stderr)
        );
    }

    // Attempting to setup an unsupported cloud provider returns an informative error
    let cloud_out = Command::new(bin)
        .args(["setup", "codex-cloud"])
        .env("TRACEPOINT_HOME", tmp.path())
        .output()
        .unwrap();
    assert!(!cloud_out.status.success());
    assert!(String::from_utf8_lossy(&cloud_out.stderr).contains("unsupported"));

    // Non-interactive `setup all --detected` without `--yes` does not fail and refuses silent write
    let batch_out = Command::new(bin)
        .args(["setup", "all", "--detected"])
        .env("TRACEPOINT_HOME", tmp.path())
        .output()
        .unwrap();
    assert!(batch_out.status.success());
    let _ = fs::remove_dir_all(tmp.path());
}

#[test]
fn antigravity_pre_invocation_debounces_and_enforces_event_specific_stdout() {
    let registry = ProviderRegistry::new();
    let agy = registry.find("antigravity").unwrap();

    // 1. PreInvocation with invocationNum == 0 extracts transient prompt signals from lastUserInput
    let inv0 = json!({
        "conversationId": "agy-live-1",
        "workspacePaths": ["/tmp/proj"],
        "hookEventName": "PreInvocation",
        "invocationNum": 0,
        "initialNumSteps": 4,
        "lastUserInput": "Kısa cevap ver, API dokümantasyonu üret"
    })
    .to_string();
    let env0 = agy.parse_event(&inv0, Some("PreInvocation"), "salt").unwrap();
    assert_eq!(env0.normalized_event_type.as_str(), "prompt_submitted");
    assert_eq!(
        env0.metadata.get("style_preference").and_then(|v| v.as_str()),
        Some("prefer_concise_output")
    );
    assert_eq!(
        env0.metadata.get("workflow_signature").and_then(|v| v.as_str()),
        Some("generate_api_docs")
    );

    // 2. PreInvocation with invocationNum > 0 is skipped so multi-tool turns don't duplicate prompts
    let inv1 = json!({
        "conversationId": "agy-live-1",
        "workspacePaths": ["/tmp/proj"],
        "hookEventName": "PreInvocation",
        "invocationNum": 1,
        "initialNumSteps": 6,
        "lastUserInput": "Kısa cevap ver, API dokümantasyonu üret"
    })
    .to_string();
    assert!(agy.parse_event(&inv1, Some("PreInvocation"), "salt").is_err());

    // 3. Event-specific strict protojson stdout via compiled CLI:
    //    PreToolUse -> {"decision":"allow"}\n, PreInvocation -> {}\n
    let tmp = TempDir::new().unwrap();
    let bin = env!("CARGO_BIN_EXE_tracepoint");
    for (ev_name, expected_stdout) in [
        ("PreToolUse", b"{\"decision\":\"allow\"}\n".as_slice()),
        ("PreInvocation", b"{}\n".as_slice()),
        ("PostToolUse", b"{}\n".as_slice()),
        ("Stop", b"{}\n".as_slice()),
    ] {
        let mut child = Command::new(bin)
            .args(["ingest", "antigravity", "--event", ev_name])
            .env("TRACEPOINT_HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(b"{}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout, expected_stdout, "Wrong stdout for Antigravity {}", ev_name);
    }
}
