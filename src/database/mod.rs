//! SQLite database access layer for Tracepoint (schema v1 + v2 multi-provider).
//!
//! Configured with WAL journal mode, foreign keys, and a 5-second busy timeout
//! so concurrent hook invocations from multiple agents and terminals do not conflict.

pub mod migrations;
pub mod models;

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use crate::config::restrict_file_permissions;
use models::{
    AdoptionRecord,     EventRecord, ObservationRecord, OpportunityEvidence, OpportunityRecord, OpportunityStatus,
    PatternRecord, SessionRecord,
};

pub struct Database {
    conn: Connection,
}

#[derive(Debug, Clone)]
pub struct DatabaseStats {
    pub schema_version: i64,
    pub sessions_count: usize,
    pub events_count: usize,
    pub observations_count: usize,
    pub patterns_count: usize,
    pub opportunities_count: usize,
    pub last_event_timestamp: Option<String>,
    pub last_event_provider: Option<String>,
    pub last_event_type: Option<String>,
}

impl Database {
    /// Open (or create) a SQLite database at `path`, configuring WAL + busy timeout
    /// and running any pending migrations.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Failed to create directory {}", parent.display()))?;
        }
        let mut conn = Connection::open(path)
            .with_context(|| format!("Failed to open SQLite database {}", path.display()))?;
        Self::configure_connection(&conn)?;
        migrations::run_migrations(&mut conn)?;
        restrict_file_permissions(path);
        Ok(Self { conn })
    }

    /// Open an in-memory database (useful for unit tests).
    pub fn open_in_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        Self::configure_connection(&conn)?;
        migrations::run_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    fn configure_connection(conn: &Connection) -> Result<()> {
        conn.busy_timeout(Duration::from_millis(5000))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )?;
        Ok(())
    }

    pub fn connection(&self) -> &Connection {
        &self.conn
    }

    pub fn connection_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Runs SQLite `PRAGMA integrity_check`. Returns `Ok(())` if `ok`.
    pub fn integrity_check(&self) -> Result<()> {
        let result: String = self
            .conn
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .context("Failed to execute SQLite integrity_check")?;
        if result.eq_ignore_ascii_case("ok") {
            Ok(())
        } else {
            anyhow::bail!("SQLite integrity check failed: {}", result)
        }
    }

    /// Upsert a session record. Preserves earliest `started_at` and updates
    /// `ended_at` / `end_reason` when observed.
    pub fn upsert_session(&self, session: &SessionRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO sessions
                (id, provider, project_id, started_at, ended_at, end_reason, metadata_json,
                 provider_surface, runtime_provider, host_application, execution_surface, provider_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
               ended_at = COALESCE(excluded.ended_at, sessions.ended_at),
               end_reason = COALESCE(excluded.end_reason, sessions.end_reason),
               host_application = COALESCE(sessions.host_application, excluded.host_application),
               provider_version = COALESCE(sessions.provider_version, excluded.provider_version),
               metadata_json = CASE
                 WHEN excluded.metadata_json != '{}' THEN excluded.metadata_json
                 ELSE sessions.metadata_json
               END",
            params![
                session.id,
                session.provider,
                session.project_id,
                session.started_at,
                session.ended_at,
                session.end_reason,
                session.metadata_json,
                session.provider_surface,
                session.runtime_provider,
                session.host_application,
                session.execution_surface,
                session.provider_version,
            ],
        )?;
        Ok(())
    }

    /// Record a normalized event inside a transaction, ensuring its session row exists.
    /// Returns `Ok(true)` if inserted, `Ok(false)` if deduplicated (`INSERT OR IGNORE`).
    pub fn record_event_with_session(
        &mut self,
        session: &SessionRecord,
        event: &EventRecord,
    ) -> Result<bool> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO sessions
                (id, provider, project_id, started_at, ended_at, end_reason, metadata_json,
                 provider_surface, runtime_provider, host_application, execution_surface, provider_version)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(id) DO UPDATE SET
               ended_at = COALESCE(excluded.ended_at, sessions.ended_at),
               end_reason = COALESCE(excluded.end_reason, sessions.end_reason),
               host_application = COALESCE(sessions.host_application, excluded.host_application),
               provider_version = COALESCE(sessions.provider_version, excluded.provider_version),
               metadata_json = CASE
                 WHEN excluded.metadata_json != '{}' THEN excluded.metadata_json
                 ELSE sessions.metadata_json
               END",
            params![
                session.id,
                session.provider,
                session.project_id,
                session.started_at,
                session.ended_at,
                session.end_reason,
                session.metadata_json,
                session.provider_surface,
                session.runtime_provider,
                session.host_application,
                session.execution_surface,
                session.provider_version,
            ],
        )?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO events
                (id, session_id, provider, event_type, timestamp, tool_category, status, metadata_json,
                 schema_version, provider_surface, runtime_provider, host_application, execution_surface,
                 provider_event_type, provider_turn_id, outcome, duration_ms, dedup_key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                event.id,
                event.session_id,
                event.provider,
                event.event_type,
                event.timestamp,
                event.tool_category,
                event.status,
                event.metadata_json,
                event.schema_version as i64,
                event.provider_surface,
                event.runtime_provider,
                event.host_application,
                event.execution_surface,
                event.provider_event_type,
                event.provider_turn_id,
                event.outcome,
                event.duration_ms.map(|d| d as i64),
                event.dedup_key,
            ],
        )?;
        tx.commit()?;
        Ok(inserted > 0)
    }

    pub fn list_sessions(&self, since_rfc3339: Option<&str>) -> Result<Vec<SessionRecord>> {
        let mut out = Vec::new();
        if let Some(since) = since_rfc3339 {
            let mut stmt = self.conn.prepare(
                "SELECT id, provider, project_id, started_at, ended_at, end_reason, metadata_json,
                        provider_surface, runtime_provider, host_application, execution_surface, provider_version
                 FROM sessions WHERE started_at >= ?1 ORDER BY started_at ASC",
            )?;
            let rows = stmt.query_map([since], map_session_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, provider, project_id, started_at, ended_at, end_reason, metadata_json,
                        provider_surface, runtime_provider, host_application, execution_surface, provider_version
                 FROM sessions ORDER BY started_at ASC",
            )?;
            let rows = stmt.query_map([], map_session_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn list_events(&self, since_rfc3339: Option<&str>) -> Result<Vec<EventRecord>> {
        let mut out = Vec::new();
        if let Some(since) = since_rfc3339 {
            let mut stmt = self.conn.prepare(
                "SELECT id, session_id, provider, event_type, timestamp, tool_category, status, metadata_json,
                        schema_version, provider_surface, runtime_provider, host_application, execution_surface,
                        provider_event_type, provider_turn_id, outcome, duration_ms, dedup_key
                 FROM events WHERE timestamp >= ?1 ORDER BY timestamp ASC",
            )?;
            let rows = stmt.query_map([since], map_event_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, session_id, provider, event_type, timestamp, tool_category, status, metadata_json,
                        schema_version, provider_surface, runtime_provider, host_application, execution_surface,
                        provider_event_type, provider_turn_id, outcome, duration_ms, dedup_key
                 FROM events ORDER BY timestamp ASC",
            )?;
            let rows = stmt.query_map([], map_event_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn list_events_for_session(&self, session_id: &str) -> Result<Vec<EventRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, session_id, provider, event_type, timestamp, tool_category, status, metadata_json,
                    schema_version, provider_surface, runtime_provider, host_application, execution_surface,
                    provider_event_type, provider_turn_id, outcome, duration_ms, dedup_key
             FROM events WHERE session_id = ?1 ORDER BY timestamp ASC",
        )?;
        let rows = stmt.query_map([session_id], map_event_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn upsert_observations(&mut self, observations: &[ObservationRecord]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut written = 0usize;
        for obs in observations {
            let event_ids_json = serde_json::to_string(&obs.supporting_event_ids)?;
            tx.execute(
                "INSERT INTO observations
                    (id, observation_type, category, fingerprint, session_id, project_id, provider,
                     timestamp, evidence_strength, basis, supporting_event_ids, summary)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                 ON CONFLICT(id) DO UPDATE SET
                    evidence_strength = excluded.evidence_strength,
                    basis = excluded.basis,
                    supporting_event_ids = excluded.supporting_event_ids,
                    summary = excluded.summary",
                params![
                    obs.id,
                    obs.observation_type,
                    obs.category,
                    obs.fingerprint,
                    obs.session_id,
                    obs.project_id,
                    obs.provider,
                    obs.timestamp,
                    obs.evidence_strength,
                    obs.basis,
                    event_ids_json,
                    obs.summary,
                ],
            )?;
            written += 1;
        }
        tx.commit()?;
        Ok(written)
    }

    pub fn list_observations(&self, since_rfc3339: Option<&str>) -> Result<Vec<ObservationRecord>> {
        let mut out = Vec::new();
        if let Some(since) = since_rfc3339 {
            let mut stmt = self.conn.prepare(
                "SELECT id, observation_type, category, fingerprint, session_id, project_id, provider,
                        timestamp, evidence_strength, basis, supporting_event_ids, summary
                 FROM observations WHERE timestamp >= ?1 ORDER BY timestamp ASC",
            )?;
            let rows = stmt.query_map([since], map_observation_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, observation_type, category, fingerprint, session_id, project_id, provider,
                        timestamp, evidence_strength, basis, supporting_event_ids, summary
                 FROM observations ORDER BY timestamp ASC",
            )?;
            let rows = stmt.query_map([], map_observation_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    pub fn upsert_patterns(&mut self, patterns: &[PatternRecord]) -> Result<usize> {
        let tx = self.conn.transaction()?;
        let mut written = 0usize;
        for pat in patterns {
            let projects_json = serde_json::to_string(&pat.affected_projects)?;
            let providers_json = serde_json::to_string(&pat.providers)?;
            let provider_counts_json = serde_json::to_string(&pat.provider_counts)?;
            tx.execute(
                "INSERT INTO patterns
                    (id, fingerprint, observation_type, category, scope_classification,
                     first_observed, last_observed, observation_count, distinct_sessions,
                     distinct_days, affected_projects, affected_project_count, providers,
                     provider_counts_json, evidence_summary, confidence, basis, is_noise, noise_reason)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
                 ON CONFLICT(fingerprint) DO UPDATE SET
                    scope_classification = excluded.scope_classification,
                    first_observed = CASE
                        WHEN excluded.first_observed < patterns.first_observed THEN excluded.first_observed
                        ELSE patterns.first_observed
                    END,
                    last_observed = CASE
                        WHEN excluded.last_observed > patterns.last_observed THEN excluded.last_observed
                        ELSE patterns.last_observed
                    END,
                    observation_count = excluded.observation_count,
                    distinct_sessions = excluded.distinct_sessions,
                    distinct_days = excluded.distinct_days,
                    affected_projects = excluded.affected_projects,
                    affected_project_count = excluded.affected_project_count,
                    providers = excluded.providers,
                    provider_counts_json = excluded.provider_counts_json,
                    evidence_summary = excluded.evidence_summary,
                    confidence = excluded.confidence,
                    basis = excluded.basis,
                    is_noise = excluded.is_noise,
                    noise_reason = excluded.noise_reason",
                params![
                    pat.id,
                    pat.fingerprint,
                    pat.observation_type,
                    pat.category,
                    pat.scope_classification,
                    pat.first_observed,
                    pat.last_observed,
                    pat.observation_count as i64,
                    pat.distinct_sessions as i64,
                    pat.distinct_days as i64,
                    projects_json,
                    pat.affected_project_count as i64,
                    providers_json,
                    provider_counts_json,
                    pat.evidence_summary,
                    pat.confidence,
                    pat.basis,
                    if pat.is_noise { 1i64 } else { 0i64 },
                    pat.noise_reason,
                ],
            )?;
            written += 1;
        }
        tx.commit()?;
        Ok(written)
    }

    pub fn list_patterns(&self, include_noise: bool) -> Result<Vec<PatternRecord>> {
        let sql = if include_noise {
            "SELECT id, fingerprint, observation_type, category, scope_classification,
                    first_observed, last_observed, observation_count, distinct_sessions,
                    distinct_days, affected_projects, affected_project_count, providers,
                    provider_counts_json, evidence_summary, confidence, basis, is_noise, noise_reason
             FROM patterns
             ORDER BY observation_count DESC, distinct_sessions DESC, last_observed DESC"
        } else {
            "SELECT id, fingerprint, observation_type, category, scope_classification,
                    first_observed, last_observed, observation_count, distinct_sessions,
                    distinct_days, affected_projects, affected_project_count, providers,
                    provider_counts_json, evidence_summary, confidence, basis, is_noise, noise_reason
             FROM patterns
             WHERE is_noise = 0
             ORDER BY observation_count DESC, distinct_sessions DESC, last_observed DESC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map([], map_pattern_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn get_opportunity(&self, id: &str) -> Result<Option<OpportunityRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, title, description, related_pattern_ids, supporting_evidence,
                    observation_count_at_eval, session_count_at_eval, project_count_at_eval,
                    confidence, status, dismissed_observation_count, created_at, updated_at
             FROM opportunities WHERE id = ?1",
        )?;
        let opp = stmt.query_row([id], map_opportunity_row).optional()?;
        Ok(opp)
    }

    pub fn upsert_opportunity(&self, opp: &OpportunityRecord) -> Result<()> {
        let pattern_ids_json = serde_json::to_string(&opp.related_pattern_ids)?;
        let evidence_json = serde_json::to_string(&opp.supporting_evidence)?;
        self.conn.execute(
            "INSERT INTO opportunities
                (id, title, description, related_pattern_ids, supporting_evidence,
                 observation_count_at_eval, session_count_at_eval, project_count_at_eval,
                 confidence, status, dismissed_observation_count, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                description = excluded.description,
                related_pattern_ids = excluded.related_pattern_ids,
                supporting_evidence = excluded.supporting_evidence,
                observation_count_at_eval = excluded.observation_count_at_eval,
                session_count_at_eval = excluded.session_count_at_eval,
                project_count_at_eval = excluded.project_count_at_eval,
                confidence = excluded.confidence,
                status = excluded.status,
                dismissed_observation_count = excluded.dismissed_observation_count,
                updated_at = excluded.updated_at",
            params![
                opp.id,
                opp.title,
                opp.description,
                pattern_ids_json,
                evidence_json,
                opp.observation_count_at_eval as i64,
                opp.session_count_at_eval as i64,
                opp.project_count_at_eval as i64,
                opp.confidence,
                opp.status,
                opp.dismissed_observation_count.map(|v| v as i64),
                opp.created_at,
                opp.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn update_opportunity_status(
        &self,
        id: &str,
        new_status: OpportunityStatus,
        updated_at: &str,
    ) -> Result<bool> {
        let existing = self.get_opportunity(id)?;
        let Some(mut opp) = existing else {
            return Ok(false);
        };
        opp.status = new_status.as_str().to_string();
        if new_status == OpportunityStatus::Dismissed {
            opp.dismissed_observation_count = Some(opp.observation_count_at_eval);
        } else {
            opp.dismissed_observation_count = None;
        }
        opp.updated_at = updated_at.to_string();
        self.upsert_opportunity(&opp)?;
        Ok(true)
    }

    pub fn list_opportunities(&self, status_filter: Option<&str>) -> Result<Vec<OpportunityRecord>> {
        let mut out = Vec::new();
        if let Some(status) = status_filter {
            let mut stmt = self.conn.prepare(
                "SELECT id, title, description, related_pattern_ids, supporting_evidence,
                        observation_count_at_eval, session_count_at_eval, project_count_at_eval,
                        confidence, status, dismissed_observation_count, created_at, updated_at
                 FROM opportunities WHERE status = ?1
                 ORDER BY observation_count_at_eval DESC, updated_at DESC",
            )?;
            let rows = stmt.query_map([status], map_opportunity_row)?;
            for row in rows {
                out.push(row?);
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT id, title, description, related_pattern_ids, supporting_evidence,
                        observation_count_at_eval, session_count_at_eval, project_count_at_eval,
                        confidence, status, dismissed_observation_count, created_at, updated_at
                 FROM opportunities
                 ORDER BY CASE status
                     WHEN 'adopted' THEN 0
                     WHEN 'confirmed' THEN 0
                     WHEN 'investigating' THEN 1
                     WHEN 'suggested' THEN 2
                     ELSE 3
                 END, observation_count_at_eval DESC, updated_at DESC",
            )?;
            let rows = stmt.query_map([], map_opportunity_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        Ok(out)
    }

    /// Stores an adoption. An existing one keeps its original baseline, which
    /// cannot be measured again. Returns whether it was new.
    pub fn insert_adoption(&self, adoption: &AdoptionRecord) -> Result<bool> {
        let inserted = self.conn.execute(
            "INSERT OR IGNORE INTO adoptions
                (opportunity_id, skill_name, actions_json, baseline_json, adopted_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                adoption.opportunity_id,
                adoption.skill_name,
                serde_json::to_string(&adoption.actions)?,
                serde_json::to_string(&adoption.baseline)?,
                adoption.adopted_at,
            ],
        )?;
        Ok(inserted > 0)
    }

    pub fn list_adoptions(&self) -> Result<Vec<AdoptionRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT opportunity_id, skill_name, actions_json, baseline_json, adopted_at
             FROM adoptions ORDER BY adopted_at",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (opportunity_id, skill_name, actions, baseline, adopted_at) = row?;
            out.push(AdoptionRecord {
                opportunity_id,
                skill_name,
                actions: serde_json::from_str(&actions)?,
                baseline: serde_json::from_str(&baseline)?,
                adopted_at,
            });
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<DatabaseStats> {
        let schema_version = migrations::current_schema_version(&self.conn)?;
        let sessions_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM sessions", [], |r| r.get(0))?;
        let events_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        let observations_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM observations", [], |r| r.get(0))?;
        let patterns_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM patterns", [], |r| r.get(0))?;
        let opportunities_count: i64 =
            self.conn
                .query_row("SELECT COUNT(*) FROM opportunities", [], |r| r.get(0))?;

        let last_event: Option<(String, String, String)> = self
            .conn
            .query_row(
                "SELECT timestamp, provider, event_type FROM events ORDER BY timestamp DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;

        Ok(DatabaseStats {
            schema_version,
            sessions_count: sessions_count as usize,
            events_count: events_count as usize,
            observations_count: observations_count as usize,
            patterns_count: patterns_count as usize,
            opportunities_count: opportunities_count as usize,
            last_event_timestamp: last_event.as_ref().map(|v| v.0.clone()),
            last_event_provider: last_event.as_ref().map(|v| v.1.clone()),
            last_event_type: last_event.map(|v| v.2),
        })
    }
}

fn map_session_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    Ok(SessionRecord {
        id: row.get(0)?,
        provider: row.get(1)?,
        project_id: row.get(2)?,
        started_at: row.get(3)?,
        ended_at: row.get(4)?,
        end_reason: row.get(5)?,
        metadata_json: row.get(6)?,
        provider_surface: row.get(7)?,
        runtime_provider: row.get(8)?,
        host_application: row.get(9)?,
        execution_surface: row.get(10)?,
        provider_version: row.get(11)?,
    })
}

fn map_event_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventRecord> {
    let dur: Option<i64> = row.get(16)?;
    Ok(EventRecord {
        id: row.get(0)?,
        session_id: row.get(1)?,
        provider: row.get(2)?,
        event_type: row.get(3)?,
        timestamp: row.get(4)?,
        tool_category: row.get(5)?,
        status: row.get(6)?,
        metadata_json: row.get(7)?,
        schema_version: row.get::<_, i64>(8)? as u32,
        provider_surface: row.get(9)?,
        runtime_provider: row.get(10)?,
        host_application: row.get(11)?,
        execution_surface: row.get(12)?,
        provider_event_type: row.get(13)?,
        provider_turn_id: row.get(14)?,
        outcome: row.get(15)?,
        duration_ms: dur.and_then(|v| if v >= 0 { Some(v as u64) } else { None }),
        dedup_key: row.get(17)?,
    })
}

fn map_observation_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ObservationRecord> {
    let ids_raw: String = row.get(10)?;
    let supporting_event_ids: Vec<String> = serde_json::from_str(&ids_raw).unwrap_or_default();
    Ok(ObservationRecord {
        id: row.get(0)?,
        observation_type: row.get(1)?,
        category: row.get(2)?,
        fingerprint: row.get(3)?,
        session_id: row.get(4)?,
        project_id: row.get(5)?,
        provider: row.get(6)?,
        timestamp: row.get(7)?,
        evidence_strength: row.get(8)?,
        basis: row.get(9)?,
        supporting_event_ids,
        summary: row.get(11)?,
    })
}

fn map_pattern_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<PatternRecord> {
    let projects_raw: String = row.get(10)?;
    let providers_raw: String = row.get(12)?;
    let provider_counts_raw: String = row.get(13)?;
    let is_noise_int: i64 = row.get(17)?;
    let provider_counts: BTreeMap<String, usize> =
        serde_json::from_str(&provider_counts_raw).unwrap_or_default();
    Ok(PatternRecord {
        id: row.get(0)?,
        fingerprint: row.get(1)?,
        observation_type: row.get(2)?,
        category: row.get(3)?,
        scope_classification: row.get(4)?,
        first_observed: row.get(5)?,
        last_observed: row.get(6)?,
        observation_count: row.get::<_, i64>(7)? as usize,
        distinct_sessions: row.get::<_, i64>(8)? as usize,
        distinct_days: row.get::<_, i64>(9)? as usize,
        affected_projects: serde_json::from_str(&projects_raw).unwrap_or_default(),
        affected_project_count: row.get::<_, i64>(11)? as usize,
        providers: serde_json::from_str(&providers_raw).unwrap_or_default(),
        provider_counts,
        evidence_summary: row.get(14)?,
        confidence: row.get(15)?,
        basis: row.get(16)?,
        is_noise: is_noise_int != 0,
        noise_reason: row.get(18)?,
    })
}

fn map_opportunity_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<OpportunityRecord> {
    let patterns_raw: String = row.get(3)?;
    let evidence_raw: String = row.get(4)?;
    let dismissed_opt: Option<i64> = row.get(10)?;
    let supporting_evidence: OpportunityEvidence =
        serde_json::from_str(&evidence_raw).unwrap_or_else(|_| OpportunityEvidence {
            recurring_problem: String::new(),
            observation_count: 0,
            session_count: 0,
            day_count: 0,
            project_count: 0,
            supporting_evidence: String::new(),
            why_worth_solving: String::new(),
            what_remains_uncertain: String::new(),
            why_not_worth_building: String::new(),
            market_demand_notice: "External market demand has not been validated.".to_string(),
            recommended_tool_kind: String::new(),
            recommended_tool_proposal: String::new(),
            personal_workflow_benefit: String::new(),
            product_potential: String::new(),
            workflow: None,
        });
    Ok(OpportunityRecord {
        id: row.get(0)?,
        title: row.get(1)?,
        description: row.get(2)?,
        related_pattern_ids: serde_json::from_str(&patterns_raw).unwrap_or_default(),
        supporting_evidence,
        observation_count_at_eval: row.get::<_, i64>(5)? as usize,
        session_count_at_eval: row.get::<_, i64>(6)? as usize,
        project_count_at_eval: row.get::<_, i64>(7)? as usize,
        confidence: row.get(8)?,
        status: row.get(9)?,
        dismissed_observation_count: dismissed_opt.map(|v| v as usize),
        created_at: row.get(11)?,
        updated_at: row.get(12)?,
    })
}
