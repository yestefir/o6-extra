CREATE TABLE IF NOT EXISTS waf_management_audit (
    id BIGSERIAL PRIMARY KEY,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    entry JSONB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_waf_management_audit_time ON waf_management_audit(recorded_at);
