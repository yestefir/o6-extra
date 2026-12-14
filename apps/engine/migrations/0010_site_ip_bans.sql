CREATE TABLE IF NOT EXISTS waf_site_ip_bans (
    site TEXT NOT NULL,
    ip TEXT NOT NULL,
    reason TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,
    PRIMARY KEY (site, ip)
);

CREATE INDEX IF NOT EXISTS idx_waf_site_ip_bans_exp ON waf_site_ip_bans (expires_at);
