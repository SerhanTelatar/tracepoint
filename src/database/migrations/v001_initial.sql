-- Tracepoint Schema v1
-- Stores ONLY privacy-preserving metadata, normalized events, compact
-- observations, aggregated patterns, and candidate opportunities.
-- Raw prompts, assistant responses, source code, and tool I/O are NEVER stored.

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    project_id TEXT NOT NULL,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    end_reason TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_sessions_started_at ON sessions(started_at);
CREATE INDEX IF NOT EXISTS idx_sessions_project_id ON sessions(project_id);
CREATE INDEX IF NOT EXISTS idx_sessions_provider ON sessions(provider);

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    tool_category TEXT,
    status TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_provider_type ON events(provider, event_type);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    observation_type TEXT NOT NULL,
    category TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    session_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    evidence_strength REAL NOT NULL,
    basis TEXT NOT NULL,
    supporting_event_ids TEXT NOT NULL DEFAULT '[]',
    summary TEXT NOT NULL,
    FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_observations_timestamp ON observations(timestamp);
CREATE INDEX IF NOT EXISTS idx_observations_fingerprint ON observations(fingerprint);
CREATE INDEX IF NOT EXISTS idx_observations_session ON observations(session_id);

CREATE TABLE IF NOT EXISTS patterns (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL UNIQUE,
    observation_type TEXT NOT NULL,
    category TEXT NOT NULL,
    scope_classification TEXT NOT NULL,
    first_observed TEXT NOT NULL,
    last_observed TEXT NOT NULL,
    observation_count INTEGER NOT NULL,
    distinct_sessions INTEGER NOT NULL,
    distinct_days INTEGER NOT NULL,
    affected_projects TEXT NOT NULL DEFAULT '[]',
    affected_project_count INTEGER NOT NULL DEFAULT 0,
    providers TEXT NOT NULL DEFAULT '[]',
    evidence_summary TEXT NOT NULL,
    confidence TEXT NOT NULL,
    basis TEXT NOT NULL,
    is_noise INTEGER NOT NULL DEFAULT 0,
    noise_reason TEXT
);

CREATE INDEX IF NOT EXISTS idx_patterns_last_observed ON patterns(last_observed);
CREATE INDEX IF NOT EXISTS idx_patterns_observation_type ON patterns(observation_type);

CREATE TABLE IF NOT EXISTS opportunities (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    related_pattern_ids TEXT NOT NULL DEFAULT '[]',
    supporting_evidence TEXT NOT NULL DEFAULT '{}',
    observation_count_at_eval INTEGER NOT NULL DEFAULT 0,
    session_count_at_eval INTEGER NOT NULL DEFAULT 0,
    project_count_at_eval INTEGER NOT NULL DEFAULT 0,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'suggested',
    dismissed_observation_count INTEGER,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_opportunities_status ON opportunities(status);
