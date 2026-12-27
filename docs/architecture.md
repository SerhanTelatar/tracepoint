# Tracepoint Architecture

Tracepoint is a **provider-agnostic, standalone Rust CLI** backed by an embedded SQLite database (`rusqlite` with bundled `libsqlite3`). It runs 100% locally with zero background daemons, zero network calls, and zero LLM or embedding dependencies in the core engine.

## High-Level Data Flow

```text
Supported Local AI Coding Agents
(Claude Code · Codex · Antigravity · Gemini CLI · Cursor · Windsurf/Devin Local ·
 Copilot CLI · Kiro · OpenCode · Cline · Continue CLI · Pi)
        │
        ▼  Native hooks / executable scripts / JS-TS plugins
┌──────────────────────────────────────┐
│ Provider Adapter (ProviderAdapter)   │  src/providers/<provider>/
│ - Schema-specific parsing            │  Ignores transcripts & raw responses
│ - Transient Action × Subject & tool  │  Discards raw text immediately in memory
│   classification into canonical v2   │
└──────────────┬───────────────────────┘
               │
               ▼
┌──────────────────────────────────────┐
│ Privacy Guard & Deduplication        │  src/privacy/ & src/ingestion/deduplication.rs
│ - Salted IDs (`proj_*`, `sess_*`)    │  Allowlisted scalar metadata only
│ - Exact replay + cross-surface guard │  Separates runtime vs host vs surface
└──────────────┬───────────────────────┘
               │
               ▼
┌──────────────────────────────────────┐
│ Fail-Open SQLite Ingestion (v2)      │  src/ingestion/ & src/database/
│ - WAL + 5s busy timeout              │  Always exits 0; exact stdout contract
└──────────────┬───────────────────────┘
               │
               ▼  (on-demand via `analyze`, `patterns`, `opportunities`, `report`, `blueprint`)
┌──────────────────────────────────────┐
│ Deterministic Analysis & Blueprints  │  src/analysis/, src/patterns/, src/opportunities/
│ - Failures, retry loops, workflows   │  Cross-provider & cross-project attribution
│ - Semantic Action × Subject intents  │  Concrete CLI/Skill/Automation tool proposals
│ - Privacy-safe `blueprint` export    │  Hand-off to user's own coding agent
└──────────────┬───────────────────────┘
               │
               ▼
┌──────────────────────────────────────┐
│ Reports, Data Controls & Agent Skill │  src/reports/, skills/tracepoint/SKILL.md
│ - Weekly Markdown reports            │  User-approved build loop with active agent
└──────────────────────────────────────┘
```

## Module Layout

- `src/cli/` — `clap` CLI covering `init`, `providers` (`list|detect|status`), `setup`, `uninstall`, `test`, `status`, `doctor`, `analyze`, `patterns`, `opportunities`, `blueprint`, `impact`, `report`, `data` (`location|stats|export|delete`), `cleanup`, `purge`, and fail-open `ingest`.
- `src/config/` — Local directory layout (`~/.tracepoint` or `$TRACEPOINT_HOME`), `config.toml`, retention & threshold defaults, and per-installation `local_salt`.
- `src/database/` — SQLite connection management (WAL, foreign keys, 5s busy timeout), transactional forward migrations (`v001_initial.sql`, `v002_multi_provider.sql`, `v003_adoptions.sql`), and domain models.
- `src/privacy/` — Transient in-memory classifiers (`task_category`, `task_action`, `task_subject`, `workflow_signature`, `correction_signal`, canonical tool categories, command families, file groups, error classes), salted SHA-256 hashing, and the defense-in-depth `sanitize_metadata_map` guard.
- `src/privacy/actions.rs` — Parses a compound shell command into closed-vocabulary action tokens (`cd app && git add . && git commit` becomes `git_add.git_commit`), so commands behind `cd` or environment setup are still recognized.
- `src/providers/` — Versioned `ProviderAdapter` trait (`traits.rs`), declarative capabilities (`capabilities.rs`), registry (`registry.rs`), shared low-level helpers (`common.rs`), and 12 independent provider adapters.
- `src/ingestion/` — Canonical v2 `EventEnvelope` (`envelope.rs`), exact + cross-surface deduplication (`deduplication.rs`), bounded 2 MiB stdin reader, and fail-open execution.
- `src/analysis/` — Deterministic per-session rules: repeated failures, retry loops, recurring workflows, repeated corrections, possible workarounds, API failures, semantic task intents (`recurring_task_intent`), and multi-step workflow loops (`workflow_sequence`).
- `src/analysis/mining.rs` — Finds action sequences that recur across sessions, and compares runs of an adopted workflow with its skill loaded and without it (`tracepoint impact`).
- `src/patterns/` — Cross-provider & cross-project aggregation, per-provider observation counts, scope classification, confidence scoring, and noise filtering.
- `src/opportunities/` — Evidence-gated tool/automation recommendations (primary: personal workflow speedup; secondary: optional product hypothesis with mandatory market-demand disclaimer), dismissal protection, and Markdown `blueprint` generation.
- `src/reports/` — Concise 6-section Weekly Markdown Report with provider comparison tables and cross-provider pattern attribution.
- `src/retention/` & `src/diagnostics/` — Bounded retention cleanup, explicit purge, and `tracepoint doctor` integrity/privacy checks.
- `skills/tracepoint/SKILL.md` — Portable agent skill allowing Claude Code, Gemini CLI, Codex, or Antigravity to review local Tracepoint evidence and build approved tools.

## Future Extension Boundaries

- **Local MCP Server (planned, not in MVP):** Will expose read-only aggregate patterns, opportunities, and blueprints from Core without granting raw event or prompt access.
- **Optional Cloud Intelligence (future, strictly opt-in):** Local Core never depends on any remote service; any future deep semantic or market research layer will consume only user-selected, sanitized exports from `tracepoint data export`.
