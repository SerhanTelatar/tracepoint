//! Retention enforcement and explicit local data deletion.
//!
//! Default retention rules:
//! - Raw prompts, responses, tool I/O: Never persisted
//! - Tool & lifecycle event metadata (`events`): 30 days
//! - Compact analytical observations (`observations`): 90 days
//! - Aggregate patterns (`patterns`): Retained
//! - Opportunities (`opportunities`): Retained until deleted

use anyhow::{Context, Result};
use chrono::{DateTime, Duration, Utc};
use std::fs;

use crate::config::{RetentionConfig, TracepointPaths};
use crate::database::Database;

#[derive(Debug, Clone)]
pub struct CleanupReport {
    pub dry_run: bool,
    pub events_cutoff: String,
    pub observations_cutoff: String,
    pub events_removed: usize,
    pub observations_removed: usize,
    pub orphaned_sessions_removed: usize,
    pub patterns_retained: usize,
    pub opportunities_retained: usize,
}

/// Applies configured retention policies relative to `now`.
pub fn run_cleanup(
    db: &mut Database,
    retention: &RetentionConfig,
    now: DateTime<Utc>,
    dry_run: bool,
) -> Result<CleanupReport> {
    let events_cutoff = (now - Duration::days(retention.event_metadata_days as i64)).to_rfc3339();
    let observations_cutoff =
        (now - Duration::days(retention.observations_days as i64)).to_rfc3339();

    let (events_removed, observations_removed, orphaned_sessions_removed) = if dry_run {
        let conn = db.connection();
        let e: i64 = conn.query_row(
            "SELECT COUNT(*) FROM events WHERE timestamp < ?1",
            [&events_cutoff],
            |r| r.get(0),
        )?;
        let o: i64 = conn.query_row(
            "SELECT COUNT(*) FROM observations WHERE timestamp < ?1",
            [&observations_cutoff],
            |r| r.get(0),
        )?;
        let s: i64 = conn.query_row(
            "SELECT COUNT(*) FROM sessions
             WHERE started_at < ?1
               AND id NOT IN (SELECT DISTINCT session_id FROM events WHERE timestamp >= ?2)
               AND id NOT IN (SELECT DISTINCT session_id FROM observations WHERE timestamp >= ?1)",
            rusqlite::params![&observations_cutoff, &events_cutoff],
            |r| r.get(0),
        )?;
        (e as usize, o as usize, s as usize)
    } else {
        let tx = db.connection_mut().transaction()?;
        let e = tx.execute(
            "DELETE FROM events WHERE timestamp < ?1",
            [&events_cutoff],
        )?;
        let o = tx.execute(
            "DELETE FROM observations WHERE timestamp < ?1",
            [&observations_cutoff],
        )?;
        let s = tx.execute(
            "DELETE FROM sessions
             WHERE started_at < ?1
               AND id NOT IN (SELECT DISTINCT session_id FROM events)
               AND id NOT IN (SELECT DISTINCT session_id FROM observations)",
            [&observations_cutoff],
        )?;
        tx.commit()?;

        if e > 0 || o > 0 || s > 0 {
            let _ = db.connection().execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
        (e, o, s)
    };

    let patterns_retained: i64 = db
        .connection()
        .query_row("SELECT COUNT(*) FROM patterns", [], |r| r.get(0))?;
    let opportunities_retained: i64 = db
        .connection()
        .query_row("SELECT COUNT(*) FROM opportunities", [], |r| r.get(0))?;

    Ok(CleanupReport {
        dry_run,
        events_cutoff,
        observations_cutoff,
        events_removed,
        observations_removed,
        orphaned_sessions_removed,
        patterns_retained: patterns_retained as usize,
        opportunities_retained: opportunities_retained as usize,
    })
}

/// Permanently deletes all local Tracepoint database files, reports, and backups.
pub fn purge_local_data(paths: &TracepointPaths) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    for suffix in ["", "-wal", "-shm"] {
        let candidate = if suffix.is_empty() {
            paths.db_file.clone()
        } else {
            let mut os = paths.db_file.as_os_str().to_os_string();
            os.push(suffix);
            std::path::PathBuf::from(os)
        };
        if candidate.exists() {
            fs::remove_file(&candidate)
                .with_context(|| format!("Failed to remove {}", candidate.display()))?;
            removed.push(candidate.display().to_string());
        }
    }
    if paths.reports_dir.exists() {
        fs::remove_dir_all(&paths.reports_dir)
            .with_context(|| format!("Failed to remove {}", paths.reports_dir.display()))?;
        removed.push(paths.reports_dir.display().to_string());
    }
    if paths.config_file.exists() {
        fs::remove_file(&paths.config_file)
            .with_context(|| format!("Failed to remove {}", paths.config_file.display()))?;
        removed.push(paths.config_file.display().to_string());
    }
    Ok(removed)
}
