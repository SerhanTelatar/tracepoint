//! Shared low-level utilities for provider adapters.
//!
//! These helpers provide atomic JSON I/O, backups, PATH binary detection,
//! and transient tool-argument extraction without enforcing a single hook
//! format across providers.

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::database::models::CanonicalToolCategory;
use crate::privacy::actions::{parse_shell_actions, tracepoint_skill_name};
use crate::privacy::{
    canonical_category_for_command_family, classify_canonical_tool, classify_file_group_transient,
    hash_provider_event_id, hash_tool_use_id,
};

pub const MANAGED_FLAG: &str = "--managed-by tracepoint";
pub const MANAGED_HEADER: &str = "Managed by Tracepoint";

pub fn resolve_binary_path(override_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        return Ok(p.to_path_buf());
    }
    std::env::current_exe().context("Unable to determine tracepoint binary path")
}

pub fn format_ingest_command(binary_path: &Path, provider_id: &str, event_name: &str) -> String {
    let bin_str = binary_path.to_string_lossy();
    let quoted_bin = if bin_str.contains(' ') {
        format!("\"{}\"", bin_str.replace('"', "\\\""))
    } else {
        bin_str.to_string()
    };
    format!(
        "{} ingest {} --event {} {}",
        quoted_bin, provider_id, event_name, MANAGED_FLAG
    )
}

pub fn is_managed_command(cmd: &str) -> bool {
    cmd.contains(MANAGED_FLAG)
}

pub fn extract_binary_from_command(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        Some(rest[..end].to_string())
    } else {
        trimmed.split_whitespace().next().map(str::to_string)
    }
}

pub fn read_json_object_safe(path: &Path) -> Result<(Map<String, Value>, bool)> {
    if !path.exists() {
        return Ok((Map::new(), false));
    }
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok((Map::new(), true));
    }
    let parsed: Value = serde_json::from_str(&raw).with_context(|| {
        format!(
            "Configuration file {} contains malformed JSON; refusing to modify it",
            path.display()
        )
    })?;
    match parsed {
        Value::Object(map) => Ok((map, true)),
        _ => bail!(
            "Configuration file {} does not contain a top-level JSON object; refusing to modify it",
            path.display()
        ),
    }
}

pub fn create_config_backup(
    paths: &TracepointPaths,
    provider_id: &str,
    config_path: &Path,
) -> Result<PathBuf> {
    paths.ensure_dirs()?;
    let stamp = Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
    let ext = config_path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("bak");
    let backup_file = paths
        .backups_dir
        .join(format!("{}-backup-{}.{}", provider_id, stamp, ext));
    fs::copy(config_path, &backup_file).with_context(|| {
        format!(
            "Failed to create backup from {} to {}",
            config_path.display(),
            backup_file.display()
        )
    })?;
    Ok(backup_file)
}

pub fn write_json_atomically(path: &Path, root: &Map<String, Value>) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("Failed to create directory {}", parent.display()))?;
    }
    let formatted = format!(
        "{}\n",
        serde_json::to_string_pretty(&Value::Object(root.clone()))?
    );
    let tmp_name = format!(
        ".{}.tracepoint-tmp-{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config.json"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    fs::write(&tmp_path, formatted)
        .with_context(|| format!("Failed to write temporary file {}", tmp_path.display()))?;
    fs::rename(&tmp_path, path)
        .with_context(|| format!("Failed to replace {} atomically", path.display()))?;
    Ok(())
}

pub fn normalize_rfc3339_or_now(raw: Option<&str>) -> String {
    if let Some(ts) = raw {
        if let Ok(parsed) = DateTime::parse_from_rfc3339(ts) {
            return parsed.with_timezone(&Utc).to_rfc3339();
        }
        // Support Unix epoch milliseconds or seconds when provided as numeric string.
        if let Ok(epoch) = ts.trim().parse::<i64>() {
            let dt = if epoch > 10_000_000_000 {
                DateTime::from_timestamp_millis(epoch)
            } else {
                DateTime::from_timestamp(epoch, 0)
            };
            if let Some(d) = dt {
                return d.to_rfc3339();
            }
        }
    }
    Utc::now().to_rfc3339()
}

/// Checks if an executable binary exists on `$PATH`.
/// On Windows, also checks standard executable extensions (`.exe`, `.cmd`, `.bat`).
pub fn binary_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() && is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{}.{}", name, ext));
                if with_ext.is_file() && is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

#[cfg(unix)]
pub fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

/// Records the closed command family and action sequence of a shell command and
/// returns its canonical category. The command itself is discarded.
pub fn attach_shell_signals(
    command: &str,
    event_meta: &mut Map<String, Value>,
) -> CanonicalToolCategory {
    let parsed = parse_shell_actions(command);
    let family = parsed.family();
    event_meta.insert(
        "command_family".to_string(),
        Value::String(family.to_string()),
    );
    if let Some(seq) = parsed.encode() {
        event_meta.insert("action_seq".to_string(), Value::String(seq));
        event_meta.insert(
            "action_last".to_string(),
            Value::Bool(parsed.ends_with_action),
        );
    }
    canonical_category_for_command_family(family)
}

fn attach_skill_load(name: Option<String>, event_meta: &mut Map<String, Value>) {
    if let Some(name) = name {
        event_meta.insert("skill_load".to_string(), Value::String(name));
    }
}

/// Agents without a skill tool load a skill by reading `<name>/SKILL.md`.
fn skill_from_path(path: &str) -> Option<String> {
    let mut parts = path.rsplit(['/', '\\']);
    if parts.next()? != "SKILL.md" {
        return None;
    }
    tracepoint_skill_name(parts.next()?)
}

/// Transiently classifies tool name + tool input into a canonical tool category
/// and safe closed-vocabulary metadata without persisting arguments or paths.
pub fn extract_canonical_tool_signals(
    tool_name: Option<&str>,
    tool_input: Option<&Value>,
    tool_use_id: Option<&str>,
    has_mcp_context: bool,
    salt: &str,
    event_meta: &mut Map<String, Value>,
    discriminator: &mut String,
) -> (CanonicalToolCategory, Option<String>) {
    let mut category = tool_name
        .map(classify_canonical_tool)
        .unwrap_or(CanonicalToolCategory::Other);
    if has_mcp_context && category == CanonicalToolCategory::Other {
        category = CanonicalToolCategory::McpExecution;
    }
    if has_mcp_context || category == CanonicalToolCategory::McpExecution {
        event_meta.insert("is_mcp_tool".to_string(), Value::Bool(true));
    }

    let mut provider_event_id = None;
    if let Some(tid) = tool_use_id.filter(|s| !s.trim().is_empty()) {
        let hashed = hash_tool_use_id(tid, salt);
        discriminator.push(':');
        discriminator.push_str(&hashed);
        event_meta.insert("tool_use_hash".to_string(), Value::String(hashed));
        provider_event_id = Some(hash_provider_event_id(tid, salt));
    }

    if let Some(Value::Object(obj)) = tool_input {
        if tool_name.is_some_and(|t| t.eq_ignore_ascii_case("skill")) {
            let name = ["skill", "name", "id"]
                .iter()
                .find_map(|key| obj.get(*key).and_then(Value::as_str));
            attach_skill_load(name.and_then(tracepoint_skill_name), event_meta);
        }
        if category == CanonicalToolCategory::ShellExecution {
            if let Some(cmd) = obj
                .get("command")
                .or_else(|| obj.get("cmd"))
                .or_else(|| obj.get("CommandLine"))
                .and_then(Value::as_str)
            {
                category = attach_shell_signals(cmd, event_meta);
            }
        } else if matches!(
            category,
            CanonicalToolCategory::FileRead | CanonicalToolCategory::FileWrite
        ) {
            let path_opt = obj
                .get("file_path")
                .or_else(|| obj.get("path"))
                .or_else(|| obj.get("target_file"))
                .or_else(|| obj.get("TargetFile"))
                .or_else(|| obj.get("AbsolutePath"))
                .or_else(|| obj.get("notebook_path"))
                .and_then(Value::as_str);
            if let Some(path) = path_opt {
                attach_skill_load(skill_from_path(path), event_meta);
                let group = classify_file_group_transient(path);
                event_meta.insert("file_group".to_string(), Value::String(group.to_string()));
            }
        }
    }

    discriminator.push(':');
    discriminator.push_str(category.as_str());
    (category, provider_event_id)
}

/// Attaches privacy-safe transient prompt signals (including semantic Action × Subject
/// workflow signatures) to event metadata without persisting any raw prompt text.
pub fn attach_prompt_signals(
    prompt_text: &str,
    salt: &str,
    event_meta: &mut Map<String, Value>,
    discriminator: &mut String,
) {
    // A typed `/tp-…` command loads that skill without a tool call.
    if let Some(command) = prompt_text.trim().strip_prefix('/') {
        let name = command.split_whitespace().next().and_then(tracepoint_skill_name);
        attach_skill_load(name, event_meta);
    }
    let signals = crate::privacy::classify_prompt_transient(prompt_text, salt);
    event_meta.insert(
        "task_category".to_string(),
        Value::String(signals.task_category.to_string()),
    );
    event_meta.insert(
        "task_action".to_string(),
        Value::String(signals.task_action.to_string()),
    );
    event_meta.insert(
        "task_subject".to_string(),
        Value::String(signals.task_subject.to_string()),
    );
    if signals.workflow_signature != "none" {
        event_meta.insert(
            "workflow_signature".to_string(),
            Value::String(signals.workflow_signature),
        );
    }
    if signals.style_preference != "none" {
        event_meta.insert(
            "style_preference".to_string(),
            Value::String(signals.style_preference.to_string()),
        );
    }
    event_meta.insert(
        "correction_signal".to_string(),
        Value::String(signals.correction_signal.to_string()),
    );
    event_meta.insert(
        "intent_fingerprint".to_string(),
        Value::String(signals.intent_fingerprint.clone()),
    );
    event_meta.insert(
        "length_bucket".to_string(),
        Value::String(signals.length_bucket.to_string()),
    );
    discriminator.push(':');
    discriminator.push_str(&signals.intent_fingerprint);
}

/// Extracts transient error text from a JSON Value without persisting it.
pub fn extract_transient_error_text(
    primary: Option<&Value>,
    secondary: Option<&Value>,
) -> Option<String> {
    let mut combined = String::new();
    for val in [primary, secondary].into_iter().flatten() {
        match val {
            Value::Null | Value::Bool(false) => {}
            Value::Bool(true) => {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str("tool error");
            }
            Value::String(s) if !s.trim().is_empty() => {
                if !combined.is_empty() {
                    combined.push(' ');
                }
                combined.push_str(s);
            }
            Value::Object(map) => {
                if let Some(msg) = map
                    .get("message")
                    .or_else(|| map.get("type"))
                    .or_else(|| map.get("code"))
                    .or_else(|| map.get("error"))
                    .and_then(Value::as_str)
                {
                    if !combined.is_empty() {
                        combined.push(' ');
                    }
                    combined.push_str(msg);
                } else if !map.is_empty() {
                    if !combined.is_empty() {
                        combined.push(' ');
                    }
                    combined.push_str("tool error");
                }
            }
            _ => {}
        }
    }
    if combined.is_empty() {
        None
    } else {
        Some(combined)
    }
}

/// Helper for providers that use Claude-style matcher arrays under `hooks.<Event>`.
pub fn install_matcher_hooks_json(
    paths: &TracepointPaths,
    provider_id: &str,
    display_name: &str,
    config_path: &Path,
    binary_path: &Path,
    events: &[&str],
    matcher_events: &[&str],
    dry_run: bool,
    extra_warnings: Vec<String>,
) -> Result<crate::providers::traits::SetupReport> {
    let (mut root, existed) = read_json_object_safe(config_path)?;
    if let Some(existing_hooks) = root.get("hooks") {
        if !existing_hooks.is_object() {
            bail!(
                "Existing \"hooks\" field in {} is not a JSON object; refusing to modify it",
                config_path.display()
            );
        }
    }

    let hooks_obj = root
        .entry("hooks".to_string())
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .expect("validated hooks object");

    let mut added_events = Vec::new();
    let mut already_installed_events = Vec::new();
    let mut warnings = extra_warnings;

    for &event_name in events {
        if let Some(existing_val) = hooks_obj.get(event_name) {
            if !existing_val.is_array() {
                warnings.push(format!(
                    "Skipped '{}' because existing config entry is not an array.",
                    event_name
                ));
                continue;
            }
        }
        let entries = hooks_obj
            .entry(event_name.to_string())
            .or_insert_with(|| Value::Array(Vec::new()))
            .as_array_mut()
            .expect("validated event array");

        let already = entries.iter().any(|g| {
            g.get("hooks")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter().any(|h| {
                        h.get("command")
                            .and_then(Value::as_str)
                            .is_some_and(is_managed_command)
                    })
                })
                .unwrap_or(false)
        });
        if already {
            already_installed_events.push(event_name.to_string());
            continue;
        }

        let cmd = format_ingest_command(binary_path, provider_id, event_name);
        let hook = serde_json::json!({
            "type": "command",
            "command": cmd
        });
        let entry = if matcher_events.contains(&event_name) {
            serde_json::json!({ "matcher": "", "hooks": [hook] })
        } else {
            serde_json::json!({ "hooks": [hook] })
        };
        entries.push(entry);
        added_events.push(event_name.to_string());
    }

    let modified = !added_events.is_empty();
    let mut backup_path = None;
    if modified && !dry_run {
        if existed {
            backup_path = Some(create_config_backup(paths, provider_id, config_path)?);
        }
        write_json_atomically(config_path, &root)?;
    }

    Ok(crate::providers::traits::SetupReport {
        provider_id: provider_id.to_string(),
        display_name: display_name.to_string(),
        config_path: config_path.to_path_buf(),
        dry_run,
        backup_path,
        added_events,
        already_installed_events,
        removed_events: Vec::new(),
        warnings,
        modified,
    })
}

/// Helper for uninstalling Tracepoint-managed entries from Claude/Codex/Gemini/Continue style `hooks.<Event>` objects.
pub fn uninstall_matcher_hooks_json(
    paths: &TracepointPaths,
    provider_id: &str,
    display_name: &str,
    config_path: &Path,
    dry_run: bool,
) -> Result<crate::providers::traits::SetupReport> {
    if !config_path.exists() {
        return Ok(crate::providers::traits::SetupReport {
            provider_id: provider_id.to_string(),
            display_name: display_name.to_string(),
            config_path: config_path.to_path_buf(),
            dry_run,
            backup_path: None,
            added_events: Vec::new(),
            already_installed_events: Vec::new(),
            removed_events: Vec::new(),
            warnings: vec![format!(
                "Configuration file {} does not exist; nothing to remove.",
                config_path.display()
            )],
            modified: false,
        });
    }

    let (mut root, existed) = read_json_object_safe(config_path)?;
    let mut removed_events = Vec::new();

    if let Some(hooks_obj) = root.get_mut("hooks").and_then(Value::as_object_mut) {
        let keys: Vec<String> = hooks_obj.keys().cloned().collect();
        for event_name in keys {
            let mut removed_any = false;
            let mut now_empty = false;
            if let Some(groups) = hooks_obj.get_mut(&event_name).and_then(Value::as_array_mut) {
                let mut kept = Vec::with_capacity(groups.len());
                for mut group in groups.drain(..) {
                    if let Some(hooks) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                        let before = hooks.len();
                        hooks.retain(|h| {
                            let cmd_managed = h
                                .get("command")
                                .and_then(Value::as_str)
                                .is_some_and(is_managed_command);
                            let name_managed = h
                                .get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|n| n.starts_with("tracepoint-"));
                            !(cmd_managed || name_managed)
                        });
                        if hooks.len() < before {
                            removed_any = true;
                        }
                        if !hooks.is_empty() {
                            kept.push(group);
                        }
                    } else {
                        kept.push(group);
                    }
                }
                *groups = kept;
                now_empty = groups.is_empty();
            }
            if removed_any {
                removed_events.push(event_name.clone());
                if now_empty {
                    hooks_obj.remove(&event_name);
                }
            }
        }
    }

    let modified = !removed_events.is_empty();
    let mut backup_path = None;
    if modified && !dry_run {
        if existed {
            backup_path = Some(create_config_backup(paths, provider_id, config_path)?);
        }
        write_json_atomically(config_path, &root)?;
    }

    Ok(crate::providers::traits::SetupReport {
        provider_id: provider_id.to_string(),
        display_name: display_name.to_string(),
        config_path: config_path.to_path_buf(),
        dry_run,
        backup_path,
        added_events: Vec::new(),
        already_installed_events: Vec::new(),
        removed_events,
        warnings: Vec::new(),
        modified,
    })
}

/// Inspects Claude/Codex/Gemini/Continue style `hooks.<Event>` JSON configurations.
pub fn inspect_matcher_hooks_json(
    provider_id: &str,
    display_name: &str,
    config_path: &Path,
    expected_events: &[&str],
) -> crate::providers::traits::ProviderInstallStatus {
    if !config_path.exists() {
        return crate::providers::traits::ProviderInstallStatus {
            provider_id: provider_id.to_string(),
            display_name: display_name.to_string(),
            config_path: config_path.to_path_buf(),
            config_exists: false,
            valid_config: true,
            installed_events: Vec::new(),
            missing_events: expected_events.iter().map(|s| s.to_string()).collect(),
            referenced_binaries: Vec::new(),
            warnings: Vec::new(),
        };
    }

    let Ok((root, _)) = read_json_object_safe(config_path) else {
        return crate::providers::traits::ProviderInstallStatus {
            provider_id: provider_id.to_string(),
            display_name: display_name.to_string(),
            config_path: config_path.to_path_buf(),
            config_exists: true,
            valid_config: false,
            installed_events: Vec::new(),
            missing_events: expected_events.iter().map(|s| s.to_string()).collect(),
            referenced_binaries: Vec::new(),
            warnings: vec![format!("Malformed JSON in {}", config_path.display())],
        };
    };

    let mut installed_events = Vec::new();
    let mut missing_events = Vec::new();
    let mut referenced_binaries = Vec::new();
    let hooks_obj = root.get("hooks").and_then(Value::as_object);

    for &ev in expected_events {
        let mut found = false;
        if let Some(groups) = hooks_obj.and_then(|h| h.get(ev)).and_then(Value::as_array) {
            for g in groups {
                if let Some(arr) = g.get("hooks").and_then(Value::as_array) {
                    for h in arr {
                        let cmd_opt = h.get("command").and_then(Value::as_str);
                        let is_managed = cmd_opt.is_some_and(is_managed_command)
                            || h.get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|n| n.starts_with("tracepoint-"));
                        if is_managed {
                            found = true;
                            if let Some(bin) = cmd_opt.and_then(extract_binary_from_command) {
                                if !referenced_binaries.contains(&bin) {
                                    referenced_binaries.push(bin);
                                }
                            }
                        }
                    }
                }
            }
        }
        if found {
            installed_events.push(ev.to_string());
        } else {
            missing_events.push(ev.to_string());
        }
    }

    crate::providers::traits::ProviderInstallStatus {
        provider_id: provider_id.to_string(),
        display_name: display_name.to_string(),
        config_path: config_path.to_path_buf(),
        config_exists: true,
        valid_config: true,
        installed_events,
        missing_events,
        referenced_binaries,
        warnings: Vec::new(),
    }
}
