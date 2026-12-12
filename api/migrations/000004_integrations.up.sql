-- Prompt 10: conectores SIEM/SOAR por tenant + histórico de entregas/DLQ.
CREATE TABLE connectors (
    id TEXT NOT NULL,
    client_id TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    name TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL CHECK (kind IN ('syslog','cef','leef','webhook','slack','teams','pagerduty','email')),
    enabled BOOLEAN NOT NULL DEFAULT true,
    url TEXT NOT NULL DEFAULT '',
    format TEXT NOT NULL DEFAULT '',
    min_severity INTEGER NOT NULL DEFAULT 0 CHECK (min_severity BETWEEN 0 AND 2),
    events TEXT[] NOT NULL DEFAULT '{}',
    headers JSONB NOT NULL DEFAULT '{}'::jsonb,
    secret_enc TEXT NOT NULL DEFAULT '',
    smtp_host TEXT NOT NULL DEFAULT '',
    smtp_port INTEGER NOT NULL DEFAULT 0,
    smtp_from TEXT NOT NULL DEFAULT '',
    smtp_to TEXT[] NOT NULL DEFAULT '{}',
    smtp_user TEXT NOT NULL DEFAULT '',
    smtp_pass_enc TEXT NOT NULL DEFAULT '',
    sync_level TEXT NOT NULL DEFAULT '',
    created_at_ms BIGINT NOT NULL DEFAULT 0,
    updated_at_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (client_id, id)
);
CREATE TABLE deliveries (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    connector_id TEXT NOT NULL DEFAULT '',
    event_type TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'queued',
    attempts INTEGER NOT NULL DEFAULT 0,
    http_status INTEGER NOT NULL DEFAULT 0,
    error TEXT NOT NULL DEFAULT '',
    next_retry_ms BIGINT NOT NULL DEFAULT 0,
    created_at_ms BIGINT NOT NULL DEFAULT 0,
    updated_at_ms BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX deliveries_tenant_idx ON deliveries(client_id, created_at_ms DESC);
CREATE INDEX deliveries_dlq_idx ON deliveries(client_id) WHERE status='dead_letter';
