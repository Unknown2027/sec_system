package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fcf/api/migrations"
)

// PostgresStore: persistência PostgreSQL (pgx/v5, pool, queries
// parametrizadas, TX por escrita). Tenants são auto-provisionados
// (INSERT ON CONFLICT DO NOTHING) porque hoje são implícitos (client_id do JWT).
type PostgresStore struct{ pool *pgxpool.Pool }

var _ Store = (*PostgresStore)(nil)

// NewPostgres abre o pool, faz ping e aplica migrações pendentes (idempotente).
func NewPostgres(ctx context.Context, databaseURL string) (*PostgresStore, error) {
	if strings.TrimSpace(databaseURL) == "" {
		return nil, fmt.Errorf("FCF_DATABASE_URL vazio")
	}
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		return nil, fmt.Errorf("abrir pool postgres: %w", err)
	}
	pctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	if err := migrations.EnsureSchema(ctx, pool); err != nil {
		pool.Close()
		return nil, fmt.Errorf("migrações: %w", err)
	}
	return &PostgresStore{pool: pool}, nil
}

// Pool expõe o pool (testes de integração / operações administrativas).
func (s *PostgresStore) Pool() *pgxpool.Pool { return s.pool }

func (s *PostgresStore) Close() { s.pool.Close() }

func ensureTenant(ctx context.Context, tx pgx.Tx, clientID string) error {
	_, err := tx.Exec(ctx,
		`INSERT INTO tenants(client_id) VALUES ($1) ON CONFLICT (client_id) DO NOTHING`, clientID)
	return err
}

func withTx(ctx context.Context, s *PostgresStore, clientID string, fn func(pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	if clientID != "" {
		if err := ensureTenant(ctx, tx, clientID); err != nil {
			return err
		}
	}
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func isNotFound(err error) bool { return errors.Is(err, pgx.ErrNoRows) }

// --- Auditoria encadeada por tenant (append-only no DB) -------------------

func (s *PostgresStore) Audit(ctx context.Context, actor, clientID, action, detail string) (AuditEntry, error) {
	var out AuditEntry
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		// Serializa inserções do mesmo tenant: prev_hash/seq consistentes.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "audit:"+clientID); err != nil {
			return err
		}
		var lastSeq int64
		var lastHash string
		err := tx.QueryRow(ctx,
			`SELECT seq, hash FROM audit_log WHERE client_id=$1 ORDER BY seq DESC LIMIT 1`, clientID,
		).Scan(&lastSeq, &lastHash)
		if err != nil && !isNotFound(err) {
			return err
		}
		e := AuditEntry{Seq: lastSeq + 1, TimestampMs: nowMs(), Actor: actor,
			ClientID: clientID, Action: action, Detail: detail, PrevHash: lastHash}
		e.Hash = hashAudit(e)
		if _, err := tx.Exec(ctx, `
			INSERT INTO audit_log(client_id,seq,timestamp_ms,actor,action,detail,prev_hash,hash)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
			e.ClientID, e.Seq, e.TimestampMs, e.Actor, e.Action, e.Detail, e.PrevHash, e.Hash,
		); err != nil {
			return err
		}
		out = e
		return nil
	})
	return out, err
}

func (s *PostgresStore) AuditLog(ctx context.Context, clientID string) ([]AuditEntry, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT seq,timestamp_ms,actor,client_id,action,detail,prev_hash,hash FROM audit_log
		WHERE ($1='' OR client_id=$1) ORDER BY client_id, seq`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		if err := rows.Scan(&e.Seq, &e.TimestampMs, &e.Actor, &e.ClientID, &e.Action, &e.Detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- Posture / OptIns -----------------------------------------------------

func (s *PostgresStore) SetPosture(ctx context.Context, clientID, level string) error {
	if !ValidAutomation[level] {
		return fmt.Errorf("automation_level inválido %q (observe|dry_run|auto_contain)", level)
	}
	return withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO postures(client_id,automation_level) VALUES ($1,$2)
			ON CONFLICT (client_id) DO UPDATE SET automation_level=EXCLUDED.automation_level, updated_at=now()`,
			clientID, level)
		return err
	})
}

func (s *PostgresStore) Posture(ctx context.Context, clientID string) (Posture, error) {
	var lvl string
	err := s.pool.QueryRow(ctx,
		`SELECT automation_level FROM postures WHERE client_id=$1`, clientID).Scan(&lvl)
	if isNotFound(err) {
		return Posture{ClientID: clientID, AutomationLevel: "observe"}, nil
	}
	if err != nil {
		return Posture{}, err
	}
	return Posture{ClientID: clientID, AutomationLevel: lvl}, nil
}

func (s *PostgresStore) SetOptIn(ctx context.Context, clientID, module string, o OptIn) error {
	if !ValidModules[module] {
		return fmt.Errorf("módulo opt-in desconhecido %q", module)
	}
	if o.Enabled && !ConsentValid(o.ConsentRecordRef) {
		return fmt.Errorf("consent_record_ref obrigatório e válido para ativar %s (INV-1)", module)
	}
	return withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO optins(client_id,module,enabled,consent_record_ref) VALUES ($1,$2,$3,$4)
			ON CONFLICT (client_id,module) DO UPDATE SET enabled=EXCLUDED.enabled,
			consent_record_ref=EXCLUDED.consent_record_ref, updated_at=now()`,
			clientID, module, o.Enabled, o.ConsentRecordRef)
		return err
	})
}

func (s *PostgresStore) OptIns(ctx context.Context, clientID string) (map[string]OptIn, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT module,enabled,consent_record_ref FROM optins WHERE client_id=$1`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]OptIn{"ueba": {}, "dlp": {}, "network_traffic": {}}
	for rows.Next() {
		var m string
		var o OptIn
		if err := rows.Scan(&m, &o.Enabled, &o.ConsentRecordRef); err != nil {
			return nil, err
		}
		out[m] = o
	}
	return out, rows.Err()
}

// --- Protected assets / canaries ------------------------------------------

func normAsset(a string) string { return strings.ToLower(strings.TrimSpace(a)) }

func (s *PostgresStore) AddProtected(ctx context.Context, clientID, asset string) error {
	asset = normAsset(asset)
	if asset == "" {
		return nil
	}
	return withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO protected_assets(client_id,asset) VALUES ($1,$2)
			ON CONFLICT (client_id,asset) DO NOTHING`, clientID, asset)
		return err
	})
}

func (s *PostgresStore) RemoveProtected(ctx context.Context, clientID, asset string) (bool, error) {
	var n int64
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx,
			`DELETE FROM protected_assets WHERE client_id=$1 AND asset=$2`, clientID, normAsset(asset))
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	return n > 0, err
}

func (s *PostgresStore) IsProtected(ctx context.Context, clientID, target string) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx, `
		SELECT EXISTS(SELECT 1 FROM protected_assets WHERE client_id=$1 AND asset=$2)`,
		clientID, normAsset(target)).Scan(&exists)
	return exists, err
}

func (s *PostgresStore) ProtectedAssets(ctx context.Context, clientID string) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT asset FROM protected_assets WHERE client_id=$1 ORDER BY asset`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *PostgresStore) AddCanary(ctx context.Context, c Canary) (Canary, error) {
	if c.CreatedAt == 0 {
		c.CreatedAt = nowMs()
	}
	err := withTx(ctx, s, c.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO canaries(id,client_id,kind,target,active,created_at_ms) VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (client_id,id) DO UPDATE SET kind=EXCLUDED.kind,target=EXCLUDED.target,
			active=EXCLUDED.active,created_at_ms=EXCLUDED.created_at_ms`,
			c.ID, c.ClientID, c.Kind, c.Target, c.Active, c.CreatedAt)
		return err
	})
	return c, err
}

func (s *PostgresStore) Canaries(ctx context.Context, clientID string) ([]Canary, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id,client_id,kind,target,active,created_at_ms FROM canaries
		WHERE client_id=$1 ORDER BY id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Canary{}
	for rows.Next() {
		var c Canary
		if err := rows.Scan(&c.ID, &c.ClientID, &c.Kind, &c.Target, &c.Active, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *PostgresStore) RemoveCanary(ctx context.Context, clientID, id string) (bool, error) {
	var n int64
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx,
			`DELETE FROM canaries WHERE client_id=$1 AND id=$2`, clientID, id)
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	return n > 0, err
}

// --- Approvals / legal tokens ----------------------------------------------

func scanApprovalRow(row pgx.Row) (*Approval, bool, error) {
	var a Approval
	err := row.Scan(&a.ID, &a.ClientID, &a.ActionType, &a.Target, &a.CaseID,
		&a.Status, &a.RequesterSubject, &a.ConfirmerSubject, &a.ConfirmerRole, &a.ConfirmedAtMs,
		&a.Approvers, &a.Roles, &a.CreatedAt)
	if isNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if a.Approvers == nil {
		a.Approvers = []string{}
	}
	if a.Roles == nil {
		a.Roles = []string{}
	}
	deriveApproval(&a)
	return &a, true, nil
}

const approvalCols = `id,client_id,action_type,target,case_id,status,requester_subject,confirmer_subject,confirmer_role,confirmed_at_ms,approvers,roles,created_at_ms`

func (s *PostgresStore) PutApproval(ctx context.Context, a *Approval) error {
	status := a.Status
	if status == "" {
		status = ApprovalPending
	}
	approvers, roles := a.Approvers, a.Roles
	if len(approvers) == 0 && a.RequesterSubject != "" {
		approvers = []string{a.RequesterSubject}
	}
	return withTx(ctx, s, a.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO approvals(id,client_id,action_type,target,case_id,status,requester_subject,confirmer_subject,confirmer_role,confirmed_at_ms,approvers,roles,created_at_ms)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
			ON CONFLICT (id) DO UPDATE SET client_id=EXCLUDED.client_id,action_type=EXCLUDED.action_type,
			target=EXCLUDED.target,case_id=EXCLUDED.case_id,status=EXCLUDED.status,
			requester_subject=EXCLUDED.requester_subject,confirmer_subject=EXCLUDED.confirmer_subject,
			confirmer_role=EXCLUDED.confirmer_role,confirmed_at_ms=EXCLUDED.confirmed_at_ms,
			approvers=EXCLUDED.approvers,roles=EXCLUDED.roles,created_at_ms=EXCLUDED.created_at_ms`,
			a.ID, a.ClientID, a.ActionType, a.Target, a.CaseID, status, a.RequesterSubject,
			a.ConfirmerSubject, a.ConfirmerRole, a.ConfirmedAtMs, approvers, roles, a.CreatedAt)
		return err
	})
}

func (s *PostgresStore) Approval(ctx context.Context, id, clientID string) (*Approval, bool, error) {
	return scanApprovalRow(s.pool.QueryRow(ctx,
		`SELECT `+approvalCols+` FROM approvals WHERE id=$1 AND client_id=$2`, id, clientID))
}

func (s *PostgresStore) FindApproval(ctx context.Context, clientID, actionType, target, caseID string) (*Approval, bool, error) {
	return scanApprovalRow(s.pool.QueryRow(ctx, `
		SELECT `+approvalCols+` FROM approvals
		WHERE client_id=$1 AND action_type=$2 AND target=$3 AND ($4='' OR case_id=$4)
		AND status='approved'
		ORDER BY created_at_ms DESC LIMIT 1`, clientID, actionType, target, caseID))
}

// ConfirmApproval: UPDATE atómico pending -> approved (defesa em profundidade:
// a BD nunca aceita o próprio requester como confirmer, mesmo em corrida).
func (s *PostgresStore) ConfirmApproval(ctx context.Context, id, clientID, confirmerSubject, confirmerRole string) (*Approval, bool, error) {
	var out *Approval
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		a, found, err := scanApprovalRow(tx.QueryRow(ctx, `
			UPDATE approvals SET status='approved', confirmer_subject=$3, confirmer_role=$4,
			confirmed_at_ms=$5,
			approvers=CASE WHEN requester_subject='' THEN array_append(approvers,$3)
			               ELSE ARRAY[requester_subject,$3] END,
			roles=array_append(roles,$4)
			WHERE id=$1 AND client_id=$2 AND status='pending'
			AND (requester_subject='' OR requester_subject<>$3)
			RETURNING `+approvalCols, id, clientID, confirmerSubject, confirmerRole, nowMs()))
		if err != nil {
			return err
		}
		if found {
			out = a
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if out == nil {
		return nil, false, nil
	}
	return out, true, nil
}

func (s *PostgresStore) PendingApprovals(ctx context.Context, clientID string) ([]*Approval, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT `+approvalCols+` FROM approvals
		WHERE client_id=$1 AND status='pending' ORDER BY created_at_ms, id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Approval{}
	for rows.Next() {
		var a Approval
		if err := rows.Scan(&a.ID, &a.ClientID, &a.ActionType, &a.Target, &a.CaseID,
			&a.Status, &a.RequesterSubject, &a.ConfirmerSubject, &a.ConfirmerRole, &a.ConfirmedAtMs,
			&a.Approvers, &a.Roles, &a.CreatedAt); err != nil {
			return nil, err
		}
		if a.Approvers == nil {
			a.Approvers = []string{}
		}
		if a.Roles == nil {
			a.Roles = []string{}
		}
		deriveApproval(&a)
		cp := a
		out = append(out, &cp)
	}
	return out, rows.Err()
}

func (s *PostgresStore) UpsertUser(ctx context.Context, u User) error {
	return withTx(ctx, s, u.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO users(id,client_id,subject,role,mfa) VALUES (gen_random_uuid(),$1,$2,$3,$4)
			ON CONFLICT (client_id,subject) DO UPDATE SET role=EXCLUDED.role,mfa=EXCLUDED.mfa,updated_at=now()`,
			u.ClientID, u.Subject, u.Role, u.MFA)
		return err
	})
}

func (s *PostgresStore) Users(ctx context.Context, clientID string) ([]User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT client_id,subject,role,mfa FROM users WHERE client_id=$1 ORDER BY subject`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ClientID, &u.Subject, &u.Role, &u.MFA); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *PostgresStore) DeleteUser(ctx context.Context, clientID, subject string) (bool, error) {
	var n int64
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx,
			`DELETE FROM users WHERE client_id=$1 AND subject=$2`, clientID, subject)
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	return n > 0, err
}

func (s *PostgresStore) PutToken(ctx context.Context, t *LegalTokenRecord) error {
	return withTx(ctx, s, t.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO legal_tokens(token_id,client_id,case_id,revoked,issued_at_ms,expires_at_ms)
			VALUES ($1,$2,$3,$4,$5,$6)
			ON CONFLICT (token_id) DO UPDATE SET revoked=EXCLUDED.revoked`,
			t.TokenID, t.ClientID, t.CaseID, t.Revoked, t.IssuedAtMs, t.ExpiresAtMs)
		return err
	})
}

func (s *PostgresStore) TokenRevoked(ctx context.Context, tokenID string) (bool, error) {
	var revoked bool
	err := s.pool.QueryRow(ctx,
		`SELECT revoked FROM legal_tokens WHERE token_id=$1`, tokenID).Scan(&revoked)
	if isNotFound(err) {
		return true, nil // fail-closed: token desconhecido = revogado
	}
	if err != nil {
		return true, err // fail-closed também com erro de DB (handler deve abortar)
	}
	return revoked, nil
}

func (s *PostgresStore) RevokeToken(ctx context.Context, tokenID string) (bool, error) {
	var n int64
	err := withTx(ctx, s, "", func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `
			UPDATE legal_tokens SET revoked=true, revoked_at=now()
			WHERE token_id=$1 AND NOT revoked`, tokenID)
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	// Semântica antiga: true se o token existe (mesmo já revogado).
	if err == nil && n == 0 {
		var exists bool
		qerr := s.pool.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM legal_tokens WHERE token_id=$1)`, tokenID).Scan(&exists)
		return exists, qerr
	}
	return n > 0, err
}

func (s *PostgresStore) RevokeByCase(ctx context.Context, clientID, caseID string) (int, error) {
	var n int64
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		ct, err := tx.Exec(ctx, `
			UPDATE legal_tokens SET revoked=true, revoked_at=now()
			WHERE client_id=$1 AND case_id=$2 AND NOT revoked`, clientID, caseID)
		if err != nil {
			return err
		}
		n = ct.RowsAffected()
		return nil
	})
	return int(n), err
}

// --- Pending actions --------------------------------------------------------

func (s *PostgresStore) PutPending(ctx context.Context, p *PendingAction) error {
	return withTx(ctx, s, p.ClientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO pending_actions(action_id,client_id,decision_id,case_id,action_type,target,expires_at_ms,rolled_back)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (action_id) DO UPDATE SET rolled_back=EXCLUDED.rolled_back`,
			p.ActionID, p.ClientID, p.DecisionID, p.CaseID, p.ActionType, p.Target, p.ExpiresAt, p.RolledBack)
		return err
	})
}

const pendingCols = `action_id,client_id,decision_id,case_id,action_type,target,expires_at_ms,rolled_back`

func scanPending(rows pgx.Rows) ([]*PendingAction, error) {
	out := []*PendingAction{}
	for rows.Next() {
		var p PendingAction
		if err := rows.Scan(&p.ActionID, &p.ClientID, &p.DecisionID, &p.CaseID,
			&p.ActionType, &p.Target, &p.ExpiresAt, &p.RolledBack); err != nil {
			return nil, err
		}
		cp := p
		out = append(out, &cp)
	}
	return out, rows.Err()
}

func (s *PostgresStore) Pending(ctx context.Context, clientID string) ([]*PendingAction, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+pendingCols+` FROM pending_actions WHERE client_id=$1 ORDER BY created_at, action_id`, clientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanPending(rows)
}

func (s *PostgresStore) ExpireDue(ctx context.Context, clientID string, now int64) ([]*PendingAction, error) {
	var out []*PendingAction
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			UPDATE pending_actions SET rolled_back=true
			WHERE client_id=$1 AND expires_at_ms>0 AND expires_at_ms<=$2 AND NOT rolled_back
			RETURNING `+pendingCols, clientID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		out, err = scanPending(rows)
		return err
	})
	return out, err
}

func (s *PostgresStore) MarkRolledBack(ctx context.Context, actionID, clientID string) error {
	return withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			UPDATE pending_actions SET rolled_back=true WHERE action_id=$1 AND client_id=$2`,
			actionID, clientID)
		return err
	})
}

// --- Incidentes (Prompt 4) --------------------------------------------------

const incidentCols = `id,client_id,title,severity,severity_label,attack_stage,stages,ttps,ml_score,rationale,matched_rule_id,approved,status,host,source_ip,event_ids,decision_ids,decision_id,forensic_ref,first_seen_ms,last_seen_ms,created_at_ms,updated_at_ms,ti_score,ti_tags,ti_indicators,ti_reputation`

func scanIncidentRow(row pgx.Row) (*Incident, bool, error) {
	var inc Incident
	err := row.Scan(&inc.ID, &inc.ClientID, &inc.Title, &inc.Severity, &inc.SeverityLabel,
		&inc.AttackStage, &inc.Stages, &inc.TTPs, &inc.MLScore, &inc.Rationale,
		&inc.MatchedRuleID, &inc.Approved, &inc.Status, &inc.Host, &inc.SourceIP,
		&inc.EventIDs, &inc.DecisionIDs, &inc.DecisionID, &inc.ForensicRef,
		&inc.FirstSeenMs, &inc.LastSeenMs, &inc.CreatedAtMs, &inc.UpdatedAtMs,
		&inc.TIScore, &inc.TITags, &inc.TIIndicators, &inc.TIReputation)
	if isNotFound(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if inc.Stages == nil {
		inc.Stages = []string{}
	}
	if inc.TTPs == nil {
		inc.TTPs = []string{}
	}
	if inc.EventIDs == nil {
		inc.EventIDs = []string{}
	}
	if inc.DecisionIDs == nil {
		inc.DecisionIDs = []string{}
	}
	return &inc, true, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// PutIncident: upsert preservando status/created_at_ms em reingestão
// (a triagem SOC nunca é revertida pela ingestão automática).
func (s *PostgresStore) PutIncident(ctx context.Context, inc *Incident) (*Incident, error) {
	cp := cloneIncident(inc)
	normalizeIncident(cp)
	var out *Incident
	err := withTx(ctx, s, inc.ClientID, func(tx pgx.Tx) error {
		got, found, err := scanIncidentRow(tx.QueryRow(ctx,
			`INSERT INTO incidents(`+incidentCols+`)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27)
			 ON CONFLICT (client_id,id) DO UPDATE SET
			   title=EXCLUDED.title,severity=EXCLUDED.severity,severity_label=EXCLUDED.severity_label,
			   attack_stage=EXCLUDED.attack_stage,stages=EXCLUDED.stages,ttps=EXCLUDED.ttps,
			   ml_score=EXCLUDED.ml_score,rationale=EXCLUDED.rationale,matched_rule_id=EXCLUDED.matched_rule_id,
			   approved=EXCLUDED.approved,host=EXCLUDED.host,source_ip=EXCLUDED.source_ip,
			   event_ids=EXCLUDED.event_ids,decision_ids=EXCLUDED.decision_ids,decision_id=EXCLUDED.decision_id,
			   forensic_ref=EXCLUDED.forensic_ref,first_seen_ms=EXCLUDED.first_seen_ms,
			   last_seen_ms=EXCLUDED.last_seen_ms,updated_at_ms=EXCLUDED.updated_at_ms,
			   ti_score=EXCLUDED.ti_score,ti_tags=EXCLUDED.ti_tags,ti_indicators=EXCLUDED.ti_indicators,ti_reputation=EXCLUDED.ti_reputation
			 RETURNING `+incidentCols,
			cp.ID, cp.ClientID, cp.Title, cp.Severity, cp.SeverityLabel, cp.AttackStage,
			nonNilStrings(cp.Stages), nonNilStrings(cp.TTPs), cp.MLScore, cp.Rationale,
			cp.MatchedRuleID, cp.Approved, cp.Status, cp.Host, cp.SourceIP,
			nonNilStrings(cp.EventIDs), nonNilStrings(cp.DecisionIDs), cp.DecisionID, cp.ForensicRef,
			cp.FirstSeenMs, cp.LastSeenMs, cp.CreatedAtMs, cp.UpdatedAtMs,
			cp.TIScore, nonNilStrings(cp.TITags), nonNilStrings(cp.TIIndicators), cp.TIReputation))
		if err != nil {
			return err
		}
		if found {
			out = got
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *PostgresStore) Incidents(ctx context.Context, clientID string, f IncidentFilter) ([]*Incident, int, error) {
	where := []string{"client_id=$1"}
	args := []any{clientID}
	add := func(cond string, v any) {
		args = append(args, v)
		where = append(where, fmt.Sprintf("%s=$%d", cond, len(args)))
	}
	if f.Severity != nil {
		add("severity", *f.Severity)
	}
	if f.Status != "" {
		add("status", f.Status)
	}
	if f.Stage != "" {
		args = append(args, f.Stage)
		where = append(where, fmt.Sprintf("(attack_stage=$%d OR $%d = ANY(stages))", len(args), len(args)))
	}
	if f.SinceMs > 0 {
		args = append(args, f.SinceMs)
		where = append(where, fmt.Sprintf("last_seen_ms>=$%d", len(args)))
	}
	if f.UntilMs > 0 {
		args = append(args, f.UntilMs)
		where = append(where, fmt.Sprintf("last_seen_ms<=$%d", len(args)))
	}
	q := strings.Join(where, " AND ")
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM incidents WHERE `+q, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	args = append(args, f.Limit, f.Offset)
	rows, err := s.pool.Query(ctx, `SELECT `+incidentCols+` FROM incidents WHERE `+q+
		fmt.Sprintf(` ORDER BY last_seen_ms DESC, id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*Incident{}
	for rows.Next() {
		inc, _, err := scanIncidentRow(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, inc)
	}
	return out, total, rows.Err()
}

func (s *PostgresStore) Incident(ctx context.Context, clientID, id string) (*Incident, bool, error) {
	return scanIncidentRow(s.pool.QueryRow(ctx,
		`SELECT `+incidentCols+` FROM incidents WHERE client_id=$1 AND id=$2`, clientID, id))
}

func (s *PostgresStore) UpdateIncidentStatus(ctx context.Context, clientID, id, status string) (*Incident, bool, error) {
	var out *Incident
	err := withTx(ctx, s, clientID, func(tx pgx.Tx) error {
		got, found, err := scanIncidentRow(tx.QueryRow(ctx,
			`UPDATE incidents SET status=$3, updated_at_ms=$4
			 WHERE client_id=$1 AND id=$2 RETURNING `+incidentCols, clientID, id, status, nowMs()))
		if err != nil {
			return err
		}
		if found {
			out = got
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if out == nil {
		return nil, false, nil
	}
	return out, true, nil
}

// --- Prompt 12: onboarding comercial + licenciamento -----------------------

func (s *PostgresStore) CreateTenant(ctx context.Context, t Tenant) error {
	id := strings.TrimSpace(t.ClientID)
	if id == "" {
		return fmt.Errorf("client_id obrigatório")
	}
	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM tenants WHERE client_id=$1)`, id).Scan(&exists)
	if err != nil {
		return err
	}
	if exists {
		return ErrTenantExists
	}
	createdMs := t.CreatedAtMs
	if createdMs == 0 {
		createdMs = nowMs()
	}
	_, err = s.pool.Exec(ctx, `
		INSERT INTO tenants(client_id,name,plan,kms_ref,edition,onboarding_ref,admin_subject,created_at_ms)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		id, t.Name, t.PlanCode, t.KMSRef, t.Edition, t.OnboardingRef, t.AdminSubject, createdMs)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrTenantExists
		}
		return err
	}
	return nil
}

func (s *PostgresStore) Tenant(ctx context.Context, clientID string) (Tenant, bool, error) {
	var t Tenant
	err := s.pool.QueryRow(ctx, `
		SELECT client_id,name,plan,kms_ref,edition,onboarding_ref,admin_subject,created_at_ms
		FROM tenants WHERE client_id=$1`, clientID).Scan(
		&t.ClientID, &t.Name, &t.PlanCode, &t.KMSRef, &t.Edition,
		&t.OnboardingRef, &t.AdminSubject, &t.CreatedAtMs)
	if isNotFound(err) {
		return Tenant{}, false, nil
	}
	if err != nil {
		return Tenant{}, false, err
	}
	return t, true, nil
}

func (s *PostgresStore) UpsertTenantPlan(ctx context.Context, p TenantPlanDTO) error {
	if strings.TrimSpace(p.ClientID) == "" {
		return fmt.Errorf("client_id obrigatório")
	}
	mods := p.Modules
	if mods == nil {
		mods = []string{}
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO tenant_plans(client_id,plan_code,max_active_agents,audit_retention_days,
			forensics_retention_days,modules,expires_at_ms,license_token,updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now())
		ON CONFLICT (client_id) DO UPDATE SET
			plan_code=EXCLUDED.plan_code,max_active_agents=EXCLUDED.max_active_agents,
			audit_retention_days=EXCLUDED.audit_retention_days,
			forensics_retention_days=EXCLUDED.forensics_retention_days,
			modules=EXCLUDED.modules,expires_at_ms=EXCLUDED.expires_at_ms,
			license_token=EXCLUDED.license_token,updated_at=now()`,
		p.ClientID, p.Code, p.MaxActiveAgents, p.AuditRetentionDays,
		p.ForensicsRetentionDays, mods, p.ExpiresAtMs, p.LicenseToken)
	return err
}

func (s *PostgresStore) TenantPlan(ctx context.Context, clientID string) (TenantPlanDTO, bool, error) {
	var p TenantPlanDTO
	err := s.pool.QueryRow(ctx, `
		SELECT client_id,plan_code,max_active_agents,audit_retention_days,
			forensics_retention_days,modules,expires_at_ms,license_token,
			COALESCE((EXTRACT(EPOCH FROM updated_at)*1000)::bigint,0)
		FROM tenant_plans WHERE client_id=$1`, clientID).Scan(
		&p.ClientID, &p.Code, &p.MaxActiveAgents, &p.AuditRetentionDays,
		&p.ForensicsRetentionDays, &p.Modules, &p.ExpiresAtMs, &p.LicenseToken, &p.UpdatedAtMs)
	if isNotFound(err) {
		return TenantPlanDTO{}, false, nil
	}
	if err != nil {
		return TenantPlanDTO{}, false, err
	}
	if p.Modules == nil {
		p.Modules = []string{}
	}
	return p, true, nil
}


// mantém pgconn referenciado para erros de constraint futuros (ex.: 23505).
var _ = pgconn.PgError{}
