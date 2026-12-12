-- FCF Control Plane — licenciamento/Prompt 12: planos e quotas por tenant,
-- referência KMS dedicada e auditoria de onboarding. Aditivo (IF NOT EXISTS)
-- para ser idempotente contra bases já migradas (000001).

ALTER TABLE tenants ADD COLUMN IF NOT EXISTS plan             TEXT NOT NULL DEFAULT 'standard';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS kms_ref          TEXT NOT NULL DEFAULT '';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS edition          TEXT NOT NULL DEFAULT 'standard_b2b';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS onboarding_ref   TEXT NOT NULL DEFAULT '';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS admin_subject    TEXT NOT NULL DEFAULT '';
ALTER TABLE tenants ADD COLUMN IF NOT EXISTS created_at_ms    BIGINT NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS tenant_plans (
    client_id            TEXT PRIMARY KEY REFERENCES tenants(client_id) ON DELETE CASCADE,
    plan_code            TEXT NOT NULL DEFAULT 'standard',
    max_active_agents    INTEGER NOT NULL DEFAULT 25,
    audit_retention_days INTEGER NOT NULL DEFAULT 365,
    forensics_retention_days INTEGER NOT NULL DEFAULT 180,
    modules              TEXT[] NOT NULL DEFAULT '{}',
    expires_at_ms        BIGINT NOT NULL DEFAULT 0,
    license_token        TEXT NOT NULL DEFAULT '',
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS tenant_plans_client_idx ON tenant_plans(client_id);
