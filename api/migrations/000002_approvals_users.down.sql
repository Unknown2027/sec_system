-- Down: remove apenas as colunas/índice da migração 000002.
DROP INDEX IF EXISTS approvals_pending_idx;
ALTER TABLE users DROP COLUMN IF EXISTS updated_at;
ALTER TABLE approvals DROP COLUMN IF EXISTS confirmed_at_ms;
ALTER TABLE approvals DROP COLUMN IF EXISTS confirmer_role;
ALTER TABLE approvals DROP COLUMN IF EXISTS confirmer_subject;
ALTER TABLE approvals DROP COLUMN IF EXISTS requester_subject;
ALTER TABLE approvals DROP COLUMN IF EXISTS status;
