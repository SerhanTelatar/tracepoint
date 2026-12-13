//! Provider-agnostic, fail-open hook & plugin ingestion pipeline.
//!
//! Reads a bounded JSON payload from stdin, parses it through the registered
//! `ProviderAdapter`, enforces privacy sanitization and cross-surface
//! deduplication, persists the canonical `EventEnvelope` to SQLite, and writes
//! the provider's exact stdout protocol response.

pub mod deduplication;
pub mod envelope;

use anyhow::{Context, Result};
use serde_json::Value;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::config::{AppConfig, TracepointPaths};
use crate::database::models::{EventRecord, ProviderKind, SessionRecord};
use crate::database::Database;
use crate::ingestion::deduplication::is_overlapping_duplicate;
use crate::ingestion::envelope::EventEnvelope;
use crate::logging;
use crate::privacy::generate_event_id;
use crate::providers::capabilities::StdoutContract;
use crate::providers::registry::ProviderRegistry;

/// Cap stdin reads at 2 MiB so huge tool outputs cannot slow down hook latency.
const MAX_STDIN_BYTES: u64 = 2 * 1024 * 1024;

static INGEST_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub enum IngestOutcome {
    Stored(EventRecord),
    Deduplicated,
}

/// Backward-compatible entry point for `ProviderKind` callers.
pub fn ingest_payload_into_db(
    db: &mut Database,
    provider: ProviderKind,
    raw_json: &str,
    event_hint: Option<&str>,
    salt: &str,
) -> Result<EventRecord> {
    match ingest_provider_payload_into_db(
        db,
        provider.canonical_id(),
        raw_json,
        event_hint,
        salt,
        None,
        None,
    )? {
        IngestOutcome::Stored(rec) => Ok(rec),
        IngestOutcome::Deduplicated => {
            // Re-parse to return deterministic record metadata if caller expects it.
            let env = provider.parse_hook_payload(raw_json, event_hint, salt)?;
            Ok(envelope_to_event_record(&env))
        }
    }
}

/// Provider-agnostic ingestion by provider ID or alias, with deduplication and
/// optional explicit host/surface separation.
pub fn ingest_provider_payload_into_db(
    db: &mut Database,
    provider_name: &str,
    raw_json: &str,
    event_hint: Option<&str>,
    salt: &str,
    host_application: Option<String>,
    execution_surface: Option<String>,
) -> Result<IngestOutcome> {
    let registry = ProviderRegistry::new();
    let adapter = registry
        .find(provider_name)
        .with_context(|| format!("Unknown provider '{}'", provider_name))?;
    let env = adapter
        .parse_event(raw_json, event_hint, salt)?
        .with_host_context(host_application, execution_surface);
    persist_event_envelope(db, env)
}

pub fn persist_event_envelope(db: &mut Database, env: EventEnvelope) -> Result<IngestOutcome> {
    if is_overlapping_duplicate(db, &env) {
        logging::log_debug(
            "ingest",
            &format!(
                "deduplicated event provider={} type={}",
                env.provider_id,
                env.normalized_event_type.as_str()
            ),
        );
        return Ok(IngestOutcome::Deduplicated);
    }

    let session_meta_json = Value::Object(env.session_metadata.clone()).to_string();
    let session = SessionRecord {
        id: env.provider_session_id.clone(),
        provider: env.provider_id.clone(),
        project_id: env.project_id.clone(),
        started_at: env.timestamp.clone(),
        ended_at: if env.session_ended {
            Some(env.timestamp.clone())
        } else {
            None
        },
        end_reason: env.session_end_reason.clone(),
        metadata_json: session_meta_json,
        provider_surface: env.provider_surface.clone(),
        runtime_provider: Some(env.runtime_provider.clone()),
        host_application: env.host_application.clone(),
        execution_surface: env.execution_surface.clone(),
        provider_version: env.provider_version.clone(),
    };

    let event = envelope_to_event_record(&env);
    let inserted = db.record_event_with_session(&session, &event)?;
    if inserted {
        Ok(IngestOutcome::Stored(event))
    } else {
        Ok(IngestOutcome::Deduplicated)
    }
}

fn envelope_to_event_record(env: &EventEnvelope) -> EventRecord {
    let seq = INGEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    let discriminator = format!("{}:{}:{}", env.discriminator, std::process::id(), seq);
    let event_id = generate_event_id(
        &env.provider_id,
        &env.provider_session_id,
        env.normalized_event_type.as_str(),
        &env.timestamp,
        &discriminator,
    );
    let event_meta_json = Value::Object(env.metadata.clone()).to_string();

    EventRecord {
        id: event_id,
        session_id: env.provider_session_id.clone(),
        provider: env.provider_id.clone(),
        event_type: env.normalized_event_type.as_str().to_string(),
        timestamp: env.timestamp.clone(),
        tool_category: env.tool_category.map(|c| c.as_str().to_string()),
        status: Some(env.outcome.as_str().to_string()),
        metadata_json: event_meta_json,
        schema_version: env.schema_version,
        provider_surface: env.provider_surface.clone(),
        runtime_provider: Some(env.runtime_provider.clone()),
        host_application: env.host_application.clone(),
        execution_surface: env.execution_surface.clone(),
        provider_event_type: Some(env.event_type.clone()),
        provider_turn_id: env.provider_turn_id.clone(),
        outcome: Some(env.outcome.as_str().to_string()),
        duration_ms: env.duration_ms,
        dedup_key: env.dedup_key.clone(),
    }
}

/// Top-level fail-open entry point invoked by `tracepoint ingest <provider>`.
///
/// Always emits the provider's exact stdout protocol response and never exits
/// non-zero so host coding agents are never disrupted.
pub fn run_fail_open_ingest(
    paths: &TracepointPaths,
    provider_name: &str,
    event_hint: Option<&str>,
    host_application: Option<String>,
    execution_surface: Option<String>,
) {
    let registry = ProviderRegistry::new();
    let stdout_contract = registry
        .find(provider_name)
        .map(|a| a.capabilities().stdout_contract)
        .unwrap_or(StdoutContract::Empty);

    let result = ingest_from_stdin_inner(
        paths,
        &registry,
        provider_name,
        event_hint,
        host_application,
        execution_surface,
    );
    if let Err(err) = result {
        logging::log_warn(
            "ingest",
            &format!(
                "fail-open on provider={} event_hint={:?}: {}",
                provider_name,
                event_hint.unwrap_or("none"),
                err
            ),
        );
    }

    let out_bytes: &[u8] = if matches!(
        provider_name.to_ascii_lowercase().as_str(),
        "antigravity" | "google-antigravity" | "agy"
    ) {
        crate::providers::antigravity::stdout_bytes_for_event(event_hint)
    } else {
        stdout_contract.response_bytes()
    };
    if !out_bytes.is_empty() {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(out_bytes);
        let _ = stdout.flush();
    }
}

fn ingest_from_stdin_inner(
    paths: &TracepointPaths,
    registry: &ProviderRegistry,
    provider_name: &str,
    event_hint: Option<&str>,
    host_application: Option<String>,
    execution_surface: Option<String>,
) -> Result<()> {
    let adapter = registry
        .find(provider_name)
        .with_context(|| format!("Unknown provider '{}'", provider_name))?;

    let mut buf = String::new();
    let stdin = io::stdin();
    stdin
        .lock()
        .take(MAX_STDIN_BYTES)
        .read_to_string(&mut buf)?;

    if buf.trim().is_empty() {
        anyhow::bail!("empty stdin payload");
    }

    let config = load_or_initialize_config(paths);
    let mut db = Database::open(&paths.db_file)?;
    let env = adapter
        .parse_event(&buf, event_hint, &config.local_salt)?
        .with_host_context(host_application, execution_surface)
        .detect_ambient_host();

    match persist_event_envelope(&mut db, env)? {
        IngestOutcome::Stored(stored) => {
            logging::log_debug(
                "ingest",
                &format!(
                    "stored event_type={} provider={} session={}",
                    stored.event_type, stored.provider, stored.session_id
                ),
            );
        }
        IngestOutcome::Deduplicated => {
            logging::log_debug(
                "ingest",
                &format!("deduplicated event for provider={}", provider_name),
            );
        }
    }
    Ok(())
}

/// Loads `config.toml` or initializes it once on disk so `local_salt` remains
/// stable across hook invocations even if `tracepoint init` was not run first.
fn load_or_initialize_config(paths: &TracepointPaths) -> AppConfig {
    if paths.config_file.exists() {
        return AppConfig::load_or_default(paths).unwrap_or_default();
    }
    let cfg = AppConfig::default();
    let _ = cfg.save(paths);
    AppConfig::load_or_default(paths).unwrap_or(cfg)
}
