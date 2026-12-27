-- Tracepoint Schema v3 — Adopted opportunities
-- An adoption fixes the workflow being changed and how it went beforehand. The
-- baseline is stored because the events it was measured on expire.

CREATE TABLE IF NOT EXISTS adoptions (
    opportunity_id TEXT PRIMARY KEY,
    skill_name TEXT NOT NULL,
    actions_json TEXT NOT NULL,
    baseline_json TEXT NOT NULL,
    adopted_at TEXT NOT NULL
);
