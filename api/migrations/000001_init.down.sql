-- Down da migração inicial: ordem inversa (FKs). Triggers/views primeiro.
DROP TRIGGER IF EXISTS audit_log_no_delete ON audit_log;
DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
DROP FUNCTION IF EXISTS forbid_audit_mutation();
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS agents;
DROP TABLE IF EXISTS incidents;
DROP TABLE IF EXISTS pending_actions;
DROP TABLE IF EXISTS legal_tokens;
DROP TABLE IF EXISTS approvals;
DROP TABLE IF EXISTS canaries;
DROP TABLE IF EXISTS protected_assets;
DROP TABLE IF EXISTS optins;
DROP TABLE IF EXISTS postures;
DROP TABLE IF EXISTS users;
DROP TABLE IF EXISTS tenants;
