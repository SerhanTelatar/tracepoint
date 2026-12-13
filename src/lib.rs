//! Tracepoint: Local-first development intelligence tool.
//!
//! Observes supported local development-tool hook events, strips raw prompts,
//! responses, code, and tool payloads before persistence, and derives
//! deterministic recurring friction patterns and opportunity hypotheses.

pub mod analysis;
pub mod cli;
pub mod config;
pub mod database;
pub mod diagnostics;
pub mod ingestion;
pub mod logging;
pub mod opportunities;
pub mod patterns;
pub mod privacy;
pub mod providers;
pub mod reports;
pub mod retention;
