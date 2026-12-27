# Tracepoint Data Model (Schema v2)

Tracepoint stores all state in a local SQLite database (`~/.tracepoint/tracepoint.db`) managed via forward-only transactional SQL migrations recorded in `schema_migrations`:

- **v1 (`v001_initial.sql`):** Core `sessions`, `events`, `observations`, `patterns`, `opportunities` tables and indexes.
- **v3 (`v003_adoptions.sql`):** Adds the `adoptions` table.
- **v2 (`v002_multi_provider.sql`):** Additive, backward-compatible migration adding multi-provider envelope fields, host/runtime separation, cross-surface deduplication index, and per-provider pattern attribution.

## Tables

### `schema_migrations`
Tracks applied schema versions (`version`, `name`, `applied_at`).

### `sessions`
Tracks observed coding-agent sessions across any registered provider without storing full filesystem paths.

| Column | Type | Notes |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | Salted SHA-256 hash (`sess_<16-hex>`) of provider ID + raw session/conversation ID |
| `provider` | `TEXT NOT NULL` | Canonical provider ID (`claude-code`, `codex`, `antigravity`, `gemini-cli`, `cursor`, `windsurf`, `copilot`, `kiro`, `opencode`, `cline`, `continue`, `pi`, or legacy v1 `claude`/`gemini`) |
| `project_id` | `TEXT NOT NULL` | Salted SHA-256 hash (`proj_<12-hex>`) of workspace/cwd (or `proj_unknown`) |
| `started_at` | `TEXT NOT NULL` | RFC 3339 UTC timestamp |
| `ended_at` | `TEXT` | RFC 3339 UTC timestamp (only populated when directly observed) |
| `end_reason` | `TEXT` | Closed-vocabulary reason (`exit`, `clear`, `logout`, `prompt_input_exit`, `other`) |
| `metadata_json` | `TEXT NOT NULL` | Allowlisted, sanitized JSON object |
| `provider_surface` | `TEXT NOT NULL` | Provider surface (`cli`, `ide_cli`, `ide_agent`, `devin_local`, `windsurf_cascade`, `plugin_api`, `vscode_extension`, `extension_api`) |
| `runtime_provider` | `TEXT` | Underlying agent runtime ID (e.g., `codex`) |
| `host_application` | `TEXT` | Enclosing host application when embedded (e.g., `zed`, `vscode`, `cursor`, `jetbrains`) |
| `execution_surface` | `TEXT NOT NULL` | `local_cli`, `ide_agent`, `ide_terminal`, `external_agent`, `plugin_api`, `ide_extension` |
| `provider_version` | `TEXT` | Detected or payload-reported provider version when available |

### `events`
Stores normalized lifecycle and tool metadata (default retention: **30 days**).

| Column | Type | Notes |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | Deterministic event ID (`evt_<20-hex>`) |
| `session_id` | `TEXT NOT NULL` | Foreign key to `sessions(id)` (`ON DELETE CASCADE`) |
| `provider` | `TEXT NOT NULL` | Canonical provider ID |
| `event_type` | `TEXT NOT NULL` | Normalized type (`session_start`, `session_end`, `prompt_submitted`, `tool_started`, `tool_succeeded`, `tool_failed`, `turn_completed`, `turn_failed`) |
| `timestamp` | `TEXT NOT NULL` | RFC 3339 UTC timestamp |
| `tool_category` | `TEXT` | 12 canonical categories (`file_read`, `file_write`, `shell_execution`, `test_execution`, `build_execution`, `search`, `browser_interaction`, `git_operation`, `mcp_execution`, `subagent_delegation`, `planning`, `model_request`) + `other` |
| `status` / `outcome` | `TEXT` | `success`, `failure`, `interrupted`, or `unknown` |
| `metadata_json` | `TEXT NOT NULL` | Strictly allowlisted scalar metadata (`task_category`, `task_action`, `task_subject`, `workflow_signature`, `correction_signal`, `intent_fingerprint`, `command_family`, `action_seq` (dot-separated closed-vocabulary shell actions), `action_last`, `skill_load` (only names Tracepoint issued, `tp-<12-hex>`), `file_group`, `error_class`, `tool_use_hash`, etc.) |
| `schema_version` | `INTEGER NOT NULL` | Canonical envelope version (`2` for new events, `1` for migrated v1 rows) |
| `provider_surface`, `runtime_provider`, `host_application`, `execution_surface` | `TEXT` | Attribution and host/runtime separation fields |
| `provider_event_type` | `TEXT` | Original provider event name (e.g., `PostToolUseFailure`, `afterShellExecution`, `tool.execute.after`) |
| `provider_turn_id` | `TEXT` | Salted turn/generation hash (`turn_<12-hex>`) when supplied by provider |
| `duration_ms` | `INTEGER` | Populated **only** when directly supplied by the provider; never manufactured |
| `dedup_key` | `TEXT` | Unique partial index (`idx_events_dedup_key`) preventing exact event replay |

### `observations`
Stores compact per-session analytical findings derived deterministically from `events` (default retention: **90 days**).

Observation types:
- `repeated_failure` (`directly_observed`)
- `retry_loop` (`inferred` — the same action fails at least twice in a row; it ends at the first success)
- `recurring_workflow` (command families are `directly_observed`; prompt categories are `inferred` from keywords). Context only: never the basis of a suggestion.
- `action_workflow` (`directly_observed` — a sequence of concrete shell actions that recurs in at least 3 sessions)
- `first_attempt_failure` (`inferred` — a session's first run of a command failed; tests, builds and linters are excluded)
- `recurring_task_intent` (`inferred` — semantic `Action × Subject` signature from transient prompt signals)
- `workflow_sequence` (`inferred` — multi-step loops such as `ui_edit_verify_loop`, `edit_test_fix_loop`, `api_doc_sync_loop`, `env_dependency_troubleshoot_loop`)
- `repeated_correction` (`inferred`)
- `possible_workaround` (`inferred`)
- `api_turn_failure` (`directly_observed`)

### `patterns`
Aggregates observations across sessions, calendar days, projects, and providers (**retained** across cleanups).

Includes `affected_projects`, `affected_project_count`, `providers`, `provider_counts_json` (per-provider observation count map), `scope_classification` (`personal_workflow`, `project_specific_issue`, `reusable_tool_candidate`, `market_opportunity_hypothesis`), `confidence`, `basis`, `is_noise`, and `noise_reason`.

### `opportunities`
Stores evidence-gated tool recommendations and opportunity hypotheses (**retained until manually deleted**).

`supporting_evidence` JSON stores:
- `recurring_problem`, `observation_count`, `session_count`, `day_count`, `project_count`, `supporting_evidence`
- `recommended_tool_kind` (`cli_tool`, `reusable_skill`, `automation_script`, `mcp_tool`, `mini_project`)
- `recommended_tool_proposal` & `personal_workflow_benefit` (primary personal speedup)
- `product_potential` & `market_demand_notice` (`"External market demand has not been validated."`)
- `why_worth_solving`, `what_remains_uncertain`, `why_not_worth_building`
- `workflow` (observed actions, common step orders, session count, share of runs with a failed step)

### `adoptions`
One row per adopted opportunity: the skill name, the workflow's actions, the adoption time and the baseline runs (step counts, failures and seconds only). The baseline is stored because the events behind it expire after 30 days.
