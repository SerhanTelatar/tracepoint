# Tracepoint Data Model

Tracepoint stores all state in a local SQLite database (`~/.tracepoint/tracepoint.db`) managed via forward-only, transactional SQL migrations recorded in `schema_migrations`.

## Tables

### `schema_migrations`
Tracks applied schema versions (`version`, `name`, `applied_at`).

### `sessions`
Tracks observed coding-assistant sessions without storing full filesystem paths.

| Column | Type | Notes |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | Salted SHA-256 hash (`sess_<16-hex>`) of provider + raw session ID |
| `provider` | `TEXT NOT NULL` | `claude` or `gemini` |
| `project_id` | `TEXT NOT NULL` | Salted SHA-256 hash (`proj_<12-hex>`) of `cwd` (or `proj_unknown`) |
| `started_at` | `TEXT NOT NULL` | RFC 3339 UTC timestamp |
| `ended_at` | `TEXT` | RFC 3339 UTC timestamp, populated only when `SessionEnd` is directly observed |
| `end_reason` | `TEXT` | Closed-vocabulary reason (`exit`, `clear`, `logout`, `prompt_input_exit`, `other`) |
| `metadata_json` | `TEXT NOT NULL` | Allowlisted, sanitized JSON object (e.g. `{"source":"startup"}`) |

Indexes: `idx_sessions_started_at`, `idx_sessions_project_id`, `idx_sessions_provider`.

### `events`
Stores normalized lifecycle and tool metadata (default retention: **30 days**).

| Column | Type | Notes |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | Deterministic event ID (`evt_<20-hex>`) |
| `session_id` | `TEXT NOT NULL` | Foreign key to `sessions(id)` (`ON DELETE CASCADE`) |
| `provider` | `TEXT NOT NULL` | `claude` or `gemini` |
| `event_type` | `TEXT NOT NULL` | `session_start`, `session_end`, `prompt_submitted`, `tool_started`, `tool_succeeded`, `tool_failed`, `turn_completed`, `turn_failed` |
| `timestamp` | `TEXT NOT NULL` | RFC 3339 UTC timestamp |
| `tool_category` | `TEXT` | Closed tool category (`shell_command`, `file_read`, `file_write`, `search`, `web_fetch`, `mcp_tool`, `agent_subtask`, `other`) |
| `status` | `TEXT` | `success`, `failure`, `interrupted`, or `unknown` |
| `metadata_json` | `TEXT NOT NULL` | Strictly allowlisted scalar metadata (`command_family`, `file_group`, `error_class`, `task_category`, `correction_signal`, `intent_fingerprint`, etc.) |

Indexes: `idx_events_session_ts`, `idx_events_timestamp`, `idx_events_provider_type`.

### `observations`
Stores compact per-session analytical findings derived deterministically from `events` (default retention: **90 days**).

| Column | Type | Notes |
|---|---|---|
| `id` | `TEXT PRIMARY KEY` | Deterministic hash (`obs_<16-hex>`) for idempotent re-analysis |
| `observation_type` | `TEXT NOT NULL` | `repeated_failure`, `retry_loop`, `recurring_workflow`, `repeated_correction`, `possible_workaround`, `api_turn_failure` |
| `category` | `TEXT NOT NULL` | Closed-vocabulary category key |
| `fingerprint` | `TEXT NOT NULL` | Deterministic grouping key (`fp_<16-hex>`) across sessions/days/projects |
| `session_id` | `TEXT NOT NULL` | Foreign key to `sessions(id)` |
| `project_id` | `TEXT NOT NULL` | Hashed project ID |
| `provider` | `TEXT NOT NULL` | Source provider |
| `timestamp` | `TEXT NOT NULL` | Timestamp of the supporting observation |
| `evidence_strength` | `REAL NOT NULL` | Numeric weight (`0.0` to `1.0`) |
| `basis` | `TEXT NOT NULL` | `directly_observed` or `inferred` |
| `supporting_event_ids` | `TEXT NOT NULL` | JSON array of `events.id` references |
| `summary` | `TEXT NOT NULL` | Template string built only from closed-vocabulary labels and counts |

Indexes: `idx_observations_timestamp`, `idx_observations_fingerprint`, `idx_observations_session`.

### `patterns`
Aggregates observations across sessions, calendar days, and projects (**retained** across cleanup runs).

Tracks `first_observed`, `last_observed`, `observation_count`, `distinct_sessions`, `distinct_days`, `affected_projects`, `affected_project_count`, `providers`, `scope_classification` (`personal_workflow`, `project_specific_issue`, `reusable_tool_candidate`, `market_opportunity_hypothesis`), `confidence` (`low`, `medium`, `high`), `basis`, `is_noise`, and `noise_reason`.

### `opportunities`
Stores evidence-gated opportunity hypotheses (**retained until manually deleted**).

Tracks `id`, `title`, `description`, `related_pattern_ids`, `supporting_evidence` (JSON containing all 8 required explanation fields plus `"External market demand has not been validated."`), `confidence`, `status` (`suggested`, `dismissed`, `investigating`, `confirmed`), `dismissed_observation_count`, `created_at`, and `updated_at`.
