# Tracepoint Architecture

Tracepoint is a standalone, single-binary Rust CLI backed by an embedded SQLite database (`rusqlite` with bundled `libsqlite3`). It runs with zero background daemons, zero network requests, and zero LLM or embedding dependencies.

## High-Level Data Flow

```text
Claude Code / Gemini CLI hook event (JSON on stdin)
        │
        ▼
┌──────────────────────────────┐
│ Provider Adapter             │  src/providers/{claude,gemini}/
│ - Schema-specific parsing    │  Ignores transcripts & raw responses
│ - Closed-vocab classification│  Discards raw text immediately in memory
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ Privacy Guard                │  src/privacy/
│ - Salted project/session IDs │  Allowlisted keys & scalar identifiers only
│ - Secret & path rejection    │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ Fail-Open SQLite Ingestion   │  src/ingestion/ & src/database/
│ - WAL + 5s busy timeout      │  Always exits 0; respects provider stdout
└──────────────┬───────────────┘
               │
               ▼  (on-demand via `analyze`, `patterns`, `opportunities`, `report`)
┌──────────────────────────────┐
│ Deterministic Analysis       │  src/analysis/, src/patterns/, src/opportunities/
│ - Observations (observed vs  │  Repeated failures, retry loops, workflows,
│   inferred)                  │  corrections, workarounds, cross-project scope
│ - Noise filtering            │
│ - Threshold-gated hypotheses │  Always notes external demand is unvalidated
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ Weekly Markdown Report       │  src/reports/
│ - Saved under ~/.tracepoint/ │  Primary MVP interface
└──────────────────────────────┘
```

## Module Layout

- `src/cli/` — `clap` command definitions and user-facing command handlers (`init`, `setup`, `uninstall`, `status`, `doctor`, `report`, `patterns`, `opportunities`, `analyze`, `cleanup`, `purge`, `ingest`).
- `src/config/` — Local directory resolution (`~/.tracepoint` or `$TRACEPOINT_HOME`), `config.toml` persistence, retention & threshold defaults, and local salt generation.
- `src/database/` — SQLite connection management (WAL mode, foreign keys, busy timeout), versioned SQL migrations (`src/database/migrations/`), and domain models (`src/database/models/`).
- `src/privacy/` — Transient in-memory classifiers, salted hashing (`SHA-256`), secret/path detection, and the defense-in-depth `sanitize_metadata_map` guard.
- `src/providers/` — Independent Claude Code and Gemini CLI hook adapters plus backup-first, idempotent configuration management (`src/providers/setup.rs`).
- `src/ingestion/` — Bounded stdin reading (2 MiB cap), fail-open error isolation, and strict provider stdout contract enforcement.
- `src/analysis/` — Deterministic per-session observation rules (`repeated_failure`, `retry_loop`, `recurring_workflow`, `repeated_correction`, `possible_workaround`, `api_turn_failure`).
- `src/patterns/` — Cross-session / cross-day / cross-project aggregation, scope classification, confidence scoring, and noise filtering.
- `src/opportunities/` — Evidence-threshold evaluation, structured 8-point opportunity narratives, and dismissal resurfacing protection.
- `src/reports/` — Concise 6-section weekly Markdown report generation and report archive lookup.
- `src/retention/` — Retention enforcement (`events`, `observations`, orphaned sessions) and explicit data purge.
- `src/diagnostics/` — `tracepoint doctor` health, integrity, configuration, executable, permission, and privacy hygiene checks.

## Reliability & Performance Design

- **Fail-open hook path:** Even on malformed JSON, empty stdin, CLI flag mismatch, or an unavailable database, `tracepoint ingest` logs diagnostics only to `stderr` (when enabled), emits the provider's expected `stdout` response, and exits with status `0`.
- **No background daemon:** Hooks run in-process for a few milliseconds, write one small SQLite transaction in WAL mode, and exit.
- **No analysis on the hot hook path:** Pattern aggregation and opportunity scoring run on demand during `report`, `patterns`, `opportunities`, or `analyze` so hook execution stays well below the 100 ms target.
