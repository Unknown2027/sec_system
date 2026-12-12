-- FCF Control Plane — schema inicial (PostgreSQL 16+)
-- Convenção golang-migrate: NNNNNN_nome.up.sql / .down.sql.
-- tenant = client_id (identificador estável usado pelos JWT/handlers).

CREATE TABLE tenants (
    client_id  TEXT PRIMARY KEY,
    name       TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id         UUID PRIMARY KEY,
    client_id  TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    subject    TEXT NOT NULL,
    role       TEXT NOT NULL DEFAULT 'viewer',
    mfa        BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (client_id, subject)
);

CREATE TABLE postures (
    client_id        TEXT PRIMARY KEY REFERENCES tenants(client_id) ON DELETE CASCADE,
    automation_level TEXT NOT NULL DEFAULT 'observe'
                     CHECK (automation_level IN ('observe','dry_run','auto_contain')),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE optins (
    client_id         TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    module            TEXT NOT NULL CHECK (module IN ('ueba','dlp','network_traffic')),
    enabled           BOOLEAN NOT NULL DEFAULT false,
    consent_record_ref TEXT NOT NULL DEFAULT '',
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, module),
    CHECK (NOT enabled OR (consent_record_ref <> '' AND lower(consent_record_ref) <> 'null'))
);

CREATE TABLE protected_assets (
    client_id TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    asset     TEXT NOT NULL,               -- normalizado: trim + lowercase (app)
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (client_id, asset)
);

CREATE TABLE canaries (
    id         TEXT NOT NULL,
    client_id  TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    kind       TEXT NOT NULL DEFAULT 'canary',
    target     TEXT NOT NULL DEFAULT '',
    active     BOOLEAN NOT NULL DEFAULT true,
    created_at_ms BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (client_id, id)
);

CREATE TABLE approvals (
    id          TEXT PRIMARY KEY,
    client_id   TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    action_type TEXT NOT NULL,
    target      TEXT NOT NULL,
    case_id     TEXT NOT NULL DEFAULT '',
    approvers   TEXT[] NOT NULL DEFAULT '{}',
    roles       TEXT[] NOT NULL DEFAULT '{}',
    created_at_ms BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX approvals_lookup_idx ON approvals (client_id, action_type, target, case_id);

CREATE TABLE legal_tokens (
    token_id     TEXT PRIMARY KEY,
    client_id    TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    case_id      TEXT NOT NULL DEFAULT '',
    revoked      BOOLEAN NOT NULL DEFAULT false,
    issued_at_ms BIGINT NOT NULL DEFAULT 0,
    expires_at_ms BIGINT NOT NULL DEFAULT 0,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX legal_tokens_case_idx ON legal_tokens (client_id, case_id) WHERE NOT revoked;

CREATE TABLE pending_actions (
    action_id   TEXT PRIMARY KEY,
    client_id   TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    decision_id TEXT NOT NULL DEFAULT '',
    case_id     TEXT NOT NULL DEFAULT '',
    action_type TEXT NOT NULL,
    target      TEXT NOT NULL,
    expires_at_ms BIGINT NOT NULL DEFAULT 0,
    rolled_back BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX pending_actions_tenant_idx ON pending_actions (client_id);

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

CREATE TABLE agents (
    id         UUID PRIMARY KEY,
    client_id  TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    hostname   TEXT NOT NULL DEFAULT '',
    version    TEXT NOT NULL DEFAULT '',
    last_seen_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (client_id, hostname)
);

-- audit_log: APPEND-ONLY, encadeado por hash POR TENANT (client_id).
-- seq é por tenant (gerado na app sob advisory lock transacional).
CREATE TABLE audit_log (
    client_id     TEXT NOT NULL REFERENCES tenants(client_id) ON DELETE CASCADE,
    seq           BIGINT NOT NULL,
    timestamp_ms  BIGINT NOT NULL,
    actor         TEXT NOT NULL DEFAULT '',
    action        TEXT NOT NULL DEFAULT '',
    detail        TEXT NOT NULL DEFAULT '',
    prev_hash     TEXT NOT NULL DEFAULT '',
    hash          TEXT NOT NULL,
    PRIMARY KEY (client_id, seq),
    UNIQUE (hash)
);
CREATE INDEX audit_log_client_idx ON audit_log (client_id, seq);

CREATE OR REPLACE FUNCTION forbid_audit_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log is append-only: % denied', TG_OP
        USING ERRCODE = 'object_not_in_prerequisite_state';
END $$;

CREATE TRIGGER audit_log_no_update
    BEFORE UPDATE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION forbid_audit_mutation();

CREATE TRIGGER audit_log_no_delete
    BEFORE DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION forbid_audit_mutation();

-- Defesa em profundidade: revoga escrita destrutiva de PUBLIC.
REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM PUBLIC;
