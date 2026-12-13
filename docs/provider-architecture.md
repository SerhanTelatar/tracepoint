# Provider-Agnostic Architecture

Tracepoint v2 decouples core ingestion, privacy enforcement, deduplication, and cross-provider analysis from any specific coding agent.

## 1. Versioned Provider Adapter Trait (`ProviderAdapter`)

Defined in `src/providers/traits.rs` (`PROVIDER_ADAPTER_API_VERSION = 2`), every supported coding agent implements an independent adapter exposing:

- `id()` and `aliases()` — Canonical provider ID (e.g., `claude-code`, `codex`, `antigravity`, `gemini-cli`) plus backward-compatible aliases (`claude`, `gemini`, `devin-local`).
- `capabilities()` — Declarative `ProviderCapabilities` covering surfaces, support status (`native-stable`, `native-preview`, `plugin-api`, etc.), exact `StdoutContract`, event observability (`directly_observed` vs `inferred` vs `unavailable`), official doc links, and known limitations.
- `detect()` — Non-destructive local installation probe (checks binary on `$PATH` and/or provider config directory).
- `default_config_path()` & `inspect_status()` — Provider-specific configuration discovery and read-only status inspection.
- `plan_install()`, `install()`, `uninstall()` — Provider-specific safe installation (JSON matcher hooks, flat hook arrays, named hook groups, standalone manifests, executable scripts, or JS/TS plugins). Tracepoint never assumes all providers share one JSON hook format.
- `parse_event()` — Maps provider-specific JSON into a privacy-sanitized `EventEnvelope`.
- `synthetic_test_fixture()` — Verified fixture used by `tracepoint test <provider>`.

## 2. Provider Registry (`src/providers/registry.rs`)

`ProviderRegistry` holds:
1. All 12 implemented Group A + Group B `ProviderAdapter`s.
2. A transparent read-only inventory of Group C and Cloud agents (`research`, `git-fallback`, `unsupported`) so `tracepoint providers list` and `tracepoint setup <unsupported>` clearly communicate status instead of pretending unsupported tools work.

Adding a new coding agent requires implementing `ProviderAdapter` in its own module under `src/providers/<name>/` and registering one `Box::new(...)` entry in `ProviderRegistry::new()`—zero changes to ingestion, storage, or pattern detection.

## 3. Canonical Event Envelope (`src/ingestion/envelope.rs`)

Every adapter maps incoming events into schema v2 `EventEnvelope`:

- **Identity & Attribution:** `schema_version`, `provider_id`, `provider_surface`, `runtime_provider`, `host_application`, `execution_surface`, `provider_version`.
- **Hashed Correlation IDs:** `provider_session_id` (`sess_*`), optional `provider_turn_id` (`turn_*`), optional `provider_event_id` (`pevt_*`), `project_id` (`proj_*`). All hashed with local per-installation `local_salt`.
- **Normalized Semantics:** `event_type` (provider's original event name), `normalized_event_type`, `tool_category` (12 canonical categories + `other`), `outcome` (`success`, `failure`, `interrupted`, `unknown`).
- **Measured Duration Only:** `duration_ms` is populated **only** when the provider directly supplies a measured duration (e.g., Cursor `duration`, Cline `durationMs`). Tracepoint never manufactures durations.
- **Privacy-Guarded Metadata:** `metadata` passes through `privacy::sanitize_metadata_map` (strict key allowlist, scalar ASCII identifiers <= 64 chars, secret & path scanner).

## 4. Canonical Tool Categories

All provider adapters explicitly map documented tool names (and transient shell command families) into 12 canonical categories:

1. `file_read`
2. `file_write`
3. `shell_execution`
4. `test_execution`
5. `build_execution`
6. `search`
7. `browser_interaction`
8. `git_operation`
9. `mcp_execution`
10. `subagent_delegation`
11. `planning`
12. `model_request`
(plus `other` for unmapped tools).

## 5. Host and Runtime Separation

When an agent runs inside another host application (for example, Codex running inside Zed via ACP, or Claude Code inside a VS Code terminal), Tracepoint separates:

- `runtime_provider`: the underlying coding agent (`codex`, `claude-code`, etc.)
- `host_application`: the enclosing editor or host (`zed`, `vscode`, `cursor`, `jetbrains`)
- `execution_surface`: `local_cli`, `ide_agent`, `ide_terminal`, `external_agent`, `plugin_api`, `ide_extension`

Callers can pass `--host <app> --surface <surface>` to `tracepoint ingest`, and Tracepoint also performs conservative ambient detection from standard terminal/IDE env vars (`ZED_TERM`, `VSCODE_IPC_HOOK_CLI`, `TERM_PROGRAM`, `JETBRAINS_IDE`). Tracepoint prefers observing the underlying runtime rather than double-installing host + runtime hooks.

## 6. Event Deduplication (`src/ingestion/deduplication.rs`)

Deduplication runs at ingestion time before SQLite persistence:

1. **Exact Replay Protection:** Providers emitting `tool_use_id` / `callID` produce a deterministic `dedup_key` backed by a unique SQLite partial index (`idx_events_dedup_key`).
2. **Cross-Surface Overlap Guard:** Prevents double-counting within a ±2-second window on the same `project_id` + `normalized_event_type` + `tool_category` + `command_family`/`error_class` for known overlapping pairs:
   - `antigravity` ↔ `gemini-cli` (shared `~/.gemini/` root)
   - `windsurf` (Devin Local) ↔ `claude-code` (optional `.claude/` config inheritance)
   - `continue` ↔ `claude-code` (optional `~/.claude/settings.json` loading)
   - Any `host_application` + `runtime_provider` pair observing the same execution.
