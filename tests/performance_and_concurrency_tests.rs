//! Concurrent SQLite write safety and hook execution latency tests.

use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Instant;
use tempfile::TempDir;
use tracepoint::database::models::ProviderKind;
use tracepoint::database::Database;
use tracepoint::ingestion::ingest_payload_into_db;

#[test]
fn concurrent_sqlite_writes_succeed_without_data_loss() {
    let tmp = TempDir::new().unwrap();
    let db_path = tmp.path().join("concurrent.db");
    // Initialize schema once before concurrent writers start.
    {
        let _ = Database::open(&db_path).unwrap();
    }

    let thread_count = 8usize;
    let writes_per_thread = 10usize;
    let mut handles = Vec::new();

    for t in 0..thread_count {
        let p = db_path.clone();
        handles.push(thread::spawn(move || {
            for i in 0..writes_per_thread {
                let mut db = Database::open(&p).unwrap();
                let payload = format!(
                    r#"{{"session_id":"sess-t{}","cwd":"/tmp/p{}","hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"u-{}-{}","tool_input":{{"command":"cargo test"}}}}"#,
                    t,
                    t % 3,
                    t,
                    i
                );
                ingest_payload_into_db(&mut db, ProviderKind::Claude, &payload, None, "salt")
                    .unwrap();
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    let db = Database::open(&db_path).unwrap();
    db.integrity_check().unwrap();
    let stats = db.stats().unwrap();
    assert_eq!(stats.events_count, thread_count * writes_per_thread);
    assert_eq!(stats.sessions_count, thread_count);
}

#[test]
fn hook_cli_invocation_executes_quickly() {
    let tmp = TempDir::new().unwrap();
    // Initialize DB first (simulating normal installed state).
    let init = Command::new(env!("CARGO_BIN_EXE_tracepoint"))
        .arg("init")
        .env("TRACEPOINT_HOME", tmp.path())
        .output()
        .unwrap();
    assert!(init.status.success());

    let payload = include_str!("fixtures/claude_post_tool_use_failure.json");
    let iterations = 10usize;
    let mut durations_ms = Vec::with_capacity(iterations);

    for _ in 0..iterations {
        let start = Instant::now();
        let mut child = Command::new(env!("CARGO_BIN_EXE_tracepoint"))
            .args(["ingest", "claude", "--event", "PostToolUseFailure"])
            .env("TRACEPOINT_HOME", tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        let elapsed = start.elapsed().as_secs_f64() * 1000.0;
        assert!(out.status.success());
        assert!(out.stdout.is_empty());
        durations_ms.push(elapsed);
    }

    durations_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_ms = durations_ms[iterations / 2];
    eprintln!(
        "Hook invocation latency across {} runs: min={:.2}ms median={:.2}ms max={:.2}ms",
        iterations,
        durations_ms[0],
        median_ms,
        durations_ms[iterations - 1]
    );
    // Keep a generous ceiling for debug builds under CI/dev load; release benchmark
    // is measured explicitly in verification.
    assert!(
        median_ms < 250.0,
        "Median hook latency too high: {:.2}ms",
        median_ms
    );
}
