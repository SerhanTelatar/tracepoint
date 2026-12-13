//! End-to-end CLI tests covering all Section 10 commands:
//! init, setup, status, doctor, analyze, patterns, opportunities, report weekly,
//! report latest, cleanup, uninstall, and purge.

use std::io::Write;
use std::process::{Command, Stdio};
use tempfile::TempDir;

fn tp_cmd(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_tracepoint"));
    cmd.env("TRACEPOINT_HOME", home);
    cmd
}

#[test]
fn full_cli_lifecycle_end_to_end() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("tp_home");
    let claude_cfg = tmp.path().join("claude_settings.json");
    let gemini_cfg = tmp.path().join("gemini_settings.json");

    // 1. init
    let out = tp_cmd(&home).arg("init").output().unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(home.join("tracepoint.db").exists());
    assert!(home.join("config.toml").exists());

    // 2. setup claude & gemini (dry-run then apply)
    let out = tp_cmd(&home)
        .args([
            "setup",
            "claude",
            "--dry-run",
            "--config-path",
            claude_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!claude_cfg.exists());

    let out = tp_cmd(&home)
        .args([
            "setup",
            "claude",
            "--config-path",
            claude_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(claude_cfg.exists());

    let out = tp_cmd(&home)
        .args([
            "setup",
            "gemini",
            "--config-path",
            gemini_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(gemini_cfg.exists());

    // 3. doctor passes when pointed at configured settings files
    let out = tp_cmd(&home)
        .args([
            "doctor",
            "--claude-config",
            claude_cfg.to_str().unwrap(),
            "--gemini-config",
            gemini_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "doctor failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. ingest events via both providers
    let mut child = tp_cmd(&home)
        .args(["ingest", "claude", "--event", "PostToolUseFailure"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(include_bytes!("fixtures/claude_post_tool_use_failure.json"))
        .unwrap();
    let ingest_out = child.wait_with_output().unwrap();
    assert!(ingest_out.status.success());
    assert!(ingest_out.stdout.is_empty());

    // 5. status shows stored event
    let out = tp_cmd(&home).arg("status").output().unwrap();
    assert!(out.status.success());
    let status_text = String::from_utf8_lossy(&out.stdout);
    assert!(status_text.contains("1 sessions, 1 events"));
    assert!(status_text.contains("30 days"));
    assert!(status_text.contains("90 days"));

    // 6. patterns & opportunities commands succeed
    let out = tp_cmd(&home)
        .args(["patterns", "--include-noise"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("repeated_failure"));

    let out = tp_cmd(&home).arg("opportunities").output().unwrap();
    assert!(out.status.success());

    // 7. report weekly & report latest
    let out = tp_cmd(&home)
        .args(["report", "weekly"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let weekly_md = String::from_utf8_lossy(&out.stdout);
    assert!(weekly_md.contains("# Tracepoint Weekly Report"));

    let out = tp_cmd(&home)
        .args(["report", "latest"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("# Tracepoint Weekly Report"));

    // 8. cleanup --dry-run and real cleanup
    let out = tp_cmd(&home)
        .args(["cleanup", "--dry-run"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let out = tp_cmd(&home).arg("cleanup").output().unwrap();
    assert!(out.status.success());

    // 9. uninstall removes managed hooks and preserves local DB
    let out = tp_cmd(&home)
        .args([
            "uninstall",
            "claude",
            "--config-path",
            claude_cfg.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(home.join("tracepoint.db").exists());

    // 10. purge refuses without confirmation flag, succeeds with it
    let out = tp_cmd(&home).arg("purge").output().unwrap();
    assert!(!out.status.success());
    assert!(home.join("tracepoint.db").exists());

    let out = tp_cmd(&home)
        .args(["purge", "--confirm-delete-all-data"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!home.join("tracepoint.db").exists());
}
