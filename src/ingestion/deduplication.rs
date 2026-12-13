//! Event deduplication across retries, shared config surfaces (e.g., Antigravity
//! and Gemini CLI), and host/runtime overlap (e.g., Zed + Codex).

use chrono::{DateTime, Duration, Utc};
use sha2::{Digest, Sha256};

use crate::config::hex_encode;
use crate::database::Database;
use crate::ingestion::envelope::EventEnvelope;

/// Computes a deterministic exact-event deduplication key when a provider
/// exposes a unique event ID or tool invocation ID for a given event type.
pub fn compute_exact_dedup_key(envelope: &EventEnvelope) -> Option<String> {
    if let Some(ref pevt) = envelope.provider_event_id {
        let mut hasher = Sha256::new();
        hasher.update(b"tracepoint:dedup:exact:v2:");
        hasher.update(envelope.provider_id.as_bytes());
        hasher.update(b":");
        hasher.update(envelope.provider_session_id.as_bytes());
        hasher.update(b":");
        hasher.update(envelope.normalized_event_type.as_str().as_bytes());
        hasher.update(b":");
        hasher.update(pevt.as_bytes());
        return Some(format!("dd_{}", hex_encode(&hasher.finalize()[..10])));
    }
    None
}

/// Checks whether an incoming event is a duplicate of a recently stored event
/// from an overlapping provider/host pair (for example, Antigravity and Gemini
/// CLI sharing a configuration directory, or a host IDE + embedded runtime
/// emitting equivalent lifecycle signals within a 2-second window).
pub fn is_overlapping_duplicate(db: &Database, envelope: &EventEnvelope) -> bool {
    // 1. Exact dedup_key match in SQLite.
    if let Some(ref key) = envelope.dedup_key {
        let exists: i64 = db
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM events WHERE dedup_key = ?1",
                [key],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if exists > 0 {
            return true;
        }
    }

    // 2. Cross-surface / host-runtime overlap check within +/- 2 seconds on the same project.
    let Ok(ts) = DateTime::parse_from_rfc3339(&envelope.timestamp) else {
        return false;
    };
    let ts_utc = ts.with_timezone(&Utc);
    let win_start = (ts_utc - Duration::seconds(2)).to_rfc3339();
    let win_end = (ts_utc + Duration::seconds(2)).to_rfc3339();

    let tool_cat = envelope.tool_category.map(|c| c.as_str());
    let cmd_family = envelope
        .metadata
        .get("command_family")
        .and_then(|v| v.as_str());
    let error_class = envelope.metadata.get("error_class").and_then(|v| v.as_str());

    let mut stmt = match db.connection().prepare(
        "SELECT e.provider, e.runtime_provider, e.host_application, e.tool_category, e.metadata_json
         FROM events e
         JOIN sessions s ON s.id = e.session_id
         WHERE s.project_id = ?1
           AND e.event_type = ?2
           AND e.timestamp >= ?3
           AND e.timestamp <= ?4",
    ) {
        Ok(s) => s,
        Err(_) => return false,
    };

    let rows = match stmt.query_map(
        rusqlite::params![
            &envelope.project_id,
            envelope.normalized_event_type.as_str(),
            &win_start,
            &win_end
        ],
        |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, Option<String>>(3)?,
                r.get::<_, String>(4)?,
            ))
        },
    ) {
        Ok(r) => r,
        Err(_) => return false,
    };

    for row in rows.flatten() {
        let (existing_provider, existing_runtime, existing_host, existing_tool, existing_meta_raw) =
            row;

        // Only treat as cross-surface duplicate if providers belong to an overlapping pair
        // or share the same runtime/host relationship.
        let overlaps = is_overlapping_provider_pair(
            &existing_provider,
            existing_runtime.as_deref(),
            existing_host.as_deref(),
            &envelope.provider_id,
            &envelope.runtime_provider,
            envelope.host_application.as_deref(),
        );
        if !overlaps {
            continue;
        }

        if existing_tool.as_deref() != tool_cat {
            continue;
        }

        let existing_meta: serde_json::Value =
            serde_json::from_str(&existing_meta_raw).unwrap_or(serde_json::Value::Null);
        let existing_cmd = existing_meta.get("command_family").and_then(|v| v.as_str());
        let existing_err = existing_meta.get("error_class").and_then(|v| v.as_str());

        if existing_cmd == cmd_family && existing_err == error_class {
            return true;
        }
    }

    false
}

fn is_overlapping_provider_pair(
    existing_provider: &str,
    existing_runtime: Option<&str>,
    existing_host: Option<&str>,
    incoming_provider: &str,
    incoming_runtime: &str,
    incoming_host: Option<&str>,
) -> bool {
    if existing_provider == incoming_provider {
        return false;
    }
    // Antigravity and Gemini CLI share ~/.gemini/ config roots.
    let gemini_antigravity_pair = matches!(
        (existing_provider, incoming_provider),
        ("antigravity", "gemini-cli" | "gemini") | ("gemini-cli" | "gemini", "antigravity")
    );
    if gemini_antigravity_pair {
        return true;
    }
    // Devin Local and Claude Code can both read .claude/settings.json when configured.
    let devin_claude_pair = matches!(
        (existing_provider, incoming_provider),
        ("windsurf", "claude-code" | "claude") | ("claude-code" | "claude", "windsurf")
    );
    if devin_claude_pair {
        return true;
    }
    // Continue CLI can also load ~/.claude/settings.json.
    let continue_claude_pair = matches!(
        (existing_provider, incoming_provider),
        ("continue", "claude-code" | "claude") | ("claude-code" | "claude", "continue")
    );
    if continue_claude_pair {
        return true;
    }
    // Host + runtime overlap (e.g., host_application matches the other provider or same runtime).
    if existing_runtime == Some(incoming_runtime)
        || existing_host == Some(incoming_provider)
        || incoming_host == Some(existing_provider)
    {
        return true;
    }
    false
}
