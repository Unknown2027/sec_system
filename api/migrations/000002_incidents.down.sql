DROP TABLE IF EXISTS incidents;

CREATE TABLE incidents (
    id         UUID PRIMARY KEY,
    client_id  TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    case_id    TEXT NOT NULL DEFAULT '',
    title      TEXT NOT NULL DEFAULT '',
    severity   INTEGER NOT NULL DEFAULT 0,
    status     TEXT NOT NULL DEFAULT 'open',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX incidents_tenant_idx ON incidents (client_id, created_at DESC);
