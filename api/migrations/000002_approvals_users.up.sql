-- Passo 2: fluxo 4-olhos em duas etapas + gestão de utilizadores.
-- Aditivo e idempotente (ADD COLUMN IF NOT EXISTS).

ALTER TABLE approvals ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'pending'
    CHECK (status IN ('pending','approved','rejected'));
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS requester_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS confirmer_subject TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS confirmer_role TEXT NOT NULL DEFAULT '';
ALTER TABLE approvals ADD COLUMN IF NOT EXISTS confirmed_at_ms BIGINT NOT NULL DEFAULT 0;

-- Backfill: linhas antigas com 2+ aprovadores contam como approved.
UPDATE approvals SET status='approved', requester_subject=approvers[1]
    WHERE array_length(approvers,1) >= 2 AND status='pending';

CREATE INDEX IF NOT EXISTS approvals_pending_idx
    ON approvals (client_id, status, created_at_ms DESC);

ALTER TABLE users ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
