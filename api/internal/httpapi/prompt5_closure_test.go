package httpapi

// Prompt 5 (fecho): o reconciliador periódico de TTL expira ações vencidas
// e propaga RollbackAction ao Core SEM qualquer GET /actions/pending
// (a reconciliação era dependente de polling — gap fechado).
// + aliases granulares bloqueados em ativo protegido (alinhado ao Core).

import (
	"context"
	"testing"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/store"
)

func TestPrompt5ClosurePeriodicTTLReconciler(t *testing.T) {
	e := newEnv(t)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	resp := e.token(t, "resp1", "tenant-a", auth.RoleIncidentResponder, true)

	code, out := e.do(t, "POST", "/api/v1/actions", resp, map[string]any{
		"decision_id": "dec-closure-1", "action_type": "block_ip", "target": "203.0.113.60",
	})
	if code != 200 {
		t.Fatalf("dispatch: %d %v", code, out)
	}
	aid, _ := out["action_id"].(string)
	if aid == "" {
		t.Fatalf("action_id vazio: %v", out)
	}
	// Força expiração e regista o tenant no reconciliador (descoberta via
	// auth já aconteceu no POST acima).
	if err := e.srv.Store().PutPending(context.Background(), &store.PendingAction{
		ActionID: aid, ClientID: "tenant-a", DecisionID: "dec-closure-1",
		ActionType: "block_ip", Target: "203.0.113.60",
		ExpiresAt: time.Now().Add(-time.Minute).UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	before := e.core.rollbacks
	// Sem GET /actions/pending: só o reconciliador periódico (10ms).
	e.srv.cfg.TTLReconcileInterval = 10 * time.Millisecond
	cancel := e.srv.StartTTLReconciler(context.Background())
	defer cancel()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if e.core.rollbacks > before {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e.core.rollbacks <= before {
		t.Fatal("reconciliador periódico não propagou RollbackAction ao Core (sem GET)")
	}
	pend, err := e.srv.Store().Pending(context.Background(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range pend {
		if p.ActionID == aid {
			found = true
			if !p.RolledBack {
				t.Fatalf("ação expirada não marcada rolled_back: %+v", p)
			}
		}
	}
	if !found {
		t.Fatalf("ação %s ausente do ledger", aid)
	}
	// Idempotente: nova passagem não volta a propagar a mesma expiração.
	n := e.core.rollbacks
	if got := e.srv.reconcileAllTenants(context.Background()); got != 0 {
		t.Fatalf("reconciliação repetida devia ser no-op, propagou %d", got)
	}
	if e.core.rollbacks != n {
		t.Fatalf("rollback duplicado: antes=%d depois=%d", n, e.core.rollbacks)
	}
}

func TestPrompt5ClosureAliasesBlockedOnProtected(t *testing.T) {
	e := newEnv(t)
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	code, _ := e.do(t, "POST", "/api/v1/protected-assets", admin, map[string]any{"asset": "203.0.113.70"})
	if code != 200 {
		t.Fatalf("proteger ativo: %d", code)
	}
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	resp := e.token(t, "resp1", "tenant-a", auth.RoleIncidentResponder, true)
	for _, act := range []string{"block_port", "isolate_interface", "suspend_process", "kill_process", "quarantine_process"} {
		code, out := e.do(t, "POST", "/api/v1/actions", resp, map[string]any{
			"decision_id": "dec-closure-2", "action_type": act, "target": "203.0.113.70",
		})
		if code != 403 {
			t.Fatalf("%s sobre protegido: esperado 403, obtido %d %v", act, code, out)
		}
	}
	if e.core.actions != 0 {
		t.Fatalf("alias sobre protegido foi despachado ao Core (%d)", e.core.actions)
	}
	// Forense sobre protegido continua permitido (leitura, nunca mutação).
	var fout map[string]any
	code, fout = e.do(t, "POST", "/api/v1/actions", resp, map[string]any{
		"decision_id": "dec-closure-2", "action_type": "capture_forensic_snapshot", "target": "203.0.113.70",
	})
	if code == 403 {
		t.Fatalf("forensic sobre protegido devia passar, obtido 403 %v", fout)
	}
}
