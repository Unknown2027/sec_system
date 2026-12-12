-- Prompt 12: reversão da migração 000002 (licenciamento por tenant).
DROP TABLE IF EXISTS tenant_plans;

ALTER TABLE tenants DROP COLUMN IF EXISTS created_at_ms;
ALTER TABLE tenants DROP COLUMN IF EXISTS admin_subject;
ALTER TABLE tenants DROP COLUMN IF EXISTS onboarding_ref;
ALTER TABLE tenants DROP COLUMN IF EXISTS edition;
ALTER TABLE tenants DROP COLUMN IF EXISTS kms_ref;
ALTER TABLE tenants DROP COLUMN IF EXISTS plan;
