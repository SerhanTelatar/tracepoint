-- Tracepoint Schema v2 — Multi-Provider Expansion
-- Backward-compatible additive migration introducing canonical envelope fields,
-- host/runtime separation, cross-provider deduplication keys, and per-provider
-- observation attribution on aggregated patterns.

ALTER TABLE sessions ADD COLUMN provider_surface TEXT NOT NULL DEFAULT 'cli';
ALTER TABLE sessions ADD COLUMN runtime_provider TEXT;
ALTER TABLE sessions ADD COLUMN host_application TEXT;
ALTER TABLE sessions ADD COLUMN execution_surface TEXT NOT NULL DEFAULT 'local_cli';
ALTER TABLE sessions ADD COLUMN provider_version TEXT;

ALTER TABLE events ADD COLUMN schema_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE events ADD COLUMN provider_surface TEXT NOT NULL DEFAULT 'cli';
ALTER TABLE events ADD COLUMN runtime_provider TEXT;
ALTER TABLE events ADD COLUMN host_application TEXT;
ALTER TABLE events ADD COLUMN execution_surface TEXT NOT NULL DEFAULT 'local_cli';
ALTER TABLE events ADD COLUMN provider_event_type TEXT;
ALTER TABLE events ADD COLUMN provider_turn_id TEXT;
ALTER TABLE events ADD COLUMN outcome TEXT;
ALTER TABLE events ADD COLUMN duration_ms INTEGER;
ALTER TABLE events ADD COLUMN dedup_key TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_events_dedup_key
    ON events(dedup_key) WHERE dedup_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_events_runtime_provider
    ON events(runtime_provider, timestamp);

ALTER TABLE patterns ADD COLUMN provider_counts_json TEXT NOT NULL DEFAULT '{}';
