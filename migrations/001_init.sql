CREATE SCHEMA IF NOT EXISTS cors_csp_preflight_lab;

CREATE TABLE IF NOT EXISTS cors_csp_preflight_lab.policy_audits (
    id SERIAL PRIMARY KEY,
    preset_id VARCHAR(64) NOT NULL,
    scenario_label VARCHAR(160) NOT NULL,
    verdict VARCHAR(32) NOT NULL,
    health_score INTEGER NOT NULL DEFAULT 100,
    preflight_required BOOLEAN NOT NULL DEFAULT FALSE,
    finding_count INTEGER NOT NULL DEFAULT 0,
    probes_passed INTEGER NOT NULL DEFAULT 0,
    probes_total INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cors_csp_audits_created_at
    ON cors_csp_preflight_lab.policy_audits (created_at DESC);
