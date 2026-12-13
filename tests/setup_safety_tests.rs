//! Configuration safety tests for `setup` and `uninstall`.
//! Verifies backup creation, dry-run immutability, idempotency, preservation
//! of unrelated user settings/hooks, targeted removal, and malformed JSON safety.

use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use tempfile::TempDir;
use tracepoint::config::TracepointPaths;
use tracepoint::database::models::ProviderKind;
use tracepoint::providers::setup::{
    inspect_provider_status, install_provider_hooks, uninstall_provider_hooks,
};

#[test]
fn claude_setup_dry_run_idempotent_backup_and_uninstall_preserve_user_config() {
    let tmp = TempDir::new().unwrap();
    let paths = TracepointPaths::from_root_isolated(tmp.path().join("tp_home"));
    let settings_path = tmp.path().join("claude_settings.json");
    let fake_bin = PathBuf::from("/usr/local/bin/tracepoint");

    let original_json = json!({
        "theme": "dark",
        "permissions": {
            "allow": ["Bash(cargo test)"]
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "python3 ~/.claude/my_custom_guard.py"
                        }
                    ]
                }
            ]
        }
    });
    let original_text = serde_json::to_string_pretty(&original_json).unwrap();
    fs::write(&settings_path, &original_text).unwrap();

    // 1. Dry-run must NOT modify file or create backups.
    let dry = install_provider_hooks(&paths, ProviderKind::Claude, &settings_path, &fake_bin, true)
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.added_events.len(), 8);
    assert!(dry.backup_path.is_none());
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), original_text);
    assert!(!paths.backups_dir.exists());

    // 2. Real setup creates backup, preserves user settings & existing user hook.
    let applied =
        install_provider_hooks(&paths, ProviderKind::Claude, &settings_path, &fake_bin, false)
            .unwrap();
    assert!(applied.modified);
    assert_eq!(applied.added_events.len(), 8);
    let backup = applied.backup_path.expect("backup must be created");
    assert!(backup.exists());
    assert_eq!(fs::read_to_string(&backup).unwrap(), original_text);

    let after_install: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(after_install["theme"], "dark");
    assert_eq!(after_install["permissions"]["allow"][0], "Bash(cargo test)");
    let pre_tool_groups = after_install["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(pre_tool_groups.len(), 2);
    assert_eq!(
        pre_tool_groups[0]["hooks"][0]["command"],
        "python3 ~/.claude/my_custom_guard.py"
    );

    // 3. Re-running setup is idempotent (0 added, no changes).
    let second =
        install_provider_hooks(&paths, ProviderKind::Claude, &settings_path, &fake_bin, false)
            .unwrap();
    assert!(!second.modified);
    assert!(second.added_events.is_empty());
    assert_eq!(second.already_installed_events.len(), 8);

    let status = inspect_provider_status(ProviderKind::Claude, &settings_path);
    assert_eq!(status.installed_events.len(), 8);
    assert!(status.missing_events.is_empty());

    // 4. Uninstall removes ONLY Tracepoint-managed hooks and preserves custom hook + settings.
    let uninstalled =
        uninstall_provider_hooks(&paths, ProviderKind::Claude, &settings_path, false).unwrap();
    assert!(uninstalled.modified);
    assert_eq!(uninstalled.removed_events.len(), 8);
    assert!(uninstalled.backup_path.is_some());

    let after_uninstall: Value =
        serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    assert_eq!(after_uninstall["theme"], "dark");
    assert_eq!(
        after_uninstall["permissions"]["allow"][0],
        "Bash(cargo test)"
    );
    let remaining_pre = after_uninstall["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(remaining_pre.len(), 1);
    assert_eq!(
        remaining_pre[0]["hooks"][0]["command"],
        "python3 ~/.claude/my_custom_guard.py"
    );
    assert!(after_uninstall["hooks"].get("SessionStart").is_none());
}

#[test]
fn gemini_setup_preserves_hooks_config_and_warns_if_disabled() {
    let tmp = TempDir::new().unwrap();
    let paths = TracepointPaths::from_root_isolated(tmp.path().join("tp_home"));
    let settings_path = tmp.path().join("gemini_settings.json");
    let fake_bin = PathBuf::from("/usr/local/bin/tracepoint");

    fs::write(
        &settings_path,
        serde_json::to_string_pretty(&json!({
            "hooksConfig": { "enabled": false },
            "model": { "name": "gemini-2.5-pro" }
        }))
        .unwrap(),
    )
    .unwrap();

    let report =
        install_provider_hooks(&paths, ProviderKind::Gemini, &settings_path, &fake_bin, false)
            .unwrap();
    assert_eq!(report.added_events.len(), 6);
    assert!(
        !report.warnings.is_empty(),
        "Should warn when hooksConfig.enabled is false"
    );

    let after: Value = serde_json::from_str(&fs::read_to_string(&settings_path).unwrap()).unwrap();
    // Must preserve the user's explicit hooksConfig.enabled = false and model setting.
    assert_eq!(after["hooksConfig"]["enabled"], false);
    assert_eq!(after["model"]["name"], "gemini-2.5-pro");
}

#[test]
fn malformed_json_config_is_never_overwritten() {
    let tmp = TempDir::new().unwrap();
    let paths = TracepointPaths::from_root_isolated(tmp.path().join("tp_home"));
    let settings_path = tmp.path().join("broken_settings.json");
    let broken_content = "{ \"hooks\": [ broken json";
    fs::write(&settings_path, broken_content).unwrap();

    let res = install_provider_hooks(
        &paths,
        ProviderKind::Claude,
        &settings_path,
        &PathBuf::from("/usr/local/bin/tracepoint"),
        false,
    );
    assert!(res.is_err());
    assert_eq!(fs::read_to_string(&settings_path).unwrap(), broken_content);
}
