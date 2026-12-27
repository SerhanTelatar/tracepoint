//! Ordered, idempotent SQLite schema migrations.

use anyhow::{Context, Result};
use chrono::Utc;
use rusqlite::Connection;

pub struct Migration {
    pub version: i64,
    pub name: &'static str,
    pub sql: &'static str,
}

pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_schema",
        sql: include_str!("v001_initial.sql"),
    },
    Migration {
        version: 2,
        name: "multi_provider_envelope",
        sql: include_str!("v002_multi_provider.sql"),
    },
    Migration {
        version: 3,
        name: "adoptions",
        sql: include_str!("v003_adoptions.sql"),
    },
];

pub fn run_migrations(conn: &mut Connection) -> Result<usize> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        );",
    )
    .context("Failed to initialize schema_migrations table")?;

    let current_version: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )
        .context("Failed to query current schema version")?;

    let mut applied = 0usize;
    for migration in MIGRATIONS {
        if migration.version > current_version {
            let tx = conn
                .transaction()
                .with_context(|| format!("Failed to begin migration {}", migration.name))?;
            tx.execute_batch(migration.sql)
                .with_context(|| format!("Failed to apply migration {}", migration.name))?;
            tx.execute(
                "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?1, ?2, ?3)",
                rusqlite::params![migration.version, migration.name, Utc::now().to_rfc3339()],
            )
            .with_context(|| format!("Failed to record migration {}", migration.name))?;
            tx.commit()
                .with_context(|| format!("Failed to commit migration {}", migration.name))?;
            applied += 1;
        }
    }
    Ok(applied)
}

pub fn current_schema_version(conn: &Connection) -> Result<i64> {
    let exists: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='schema_migrations'",
        [],
        |row| row.get(0),
    )?;
    if exists == 0 {
        return Ok(0);
    }
    let v: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    Ok(v)
}
