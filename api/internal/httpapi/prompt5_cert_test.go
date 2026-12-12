package httpapi

// Certificação do Prompt 5 (auditoria pós-implementação):
//  - GET /actions/pending reconcilia TTL vencido: marca rolled_back no
//    ledger local E propaga RollbackAction ao Core (ordem ao agente).
//  - POST /kill-switch sem action_id (decision/case) marca no ledger
//    local todos os action_ids devolvidos pelo Core.

import (
	"context"
	"testing"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/store"
)

// TestPrompt5CertPendingExpiresTTL: ação vencida não fica "pendente" e o
// Core recebe o rollback.
func TestPrompt5CertPendingExpiresTTL(t *testing.T) {
	e := newEnv(t)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	resp := e.token(t, "resp1", "tenant-a", auth.RoleIncidentResponder, true)

	code, out := e.do(t, "POST", "/api/v1/actions", resp, map[string]any{
		"decision_id": "dec-cert-1", "action_type": "block_ip", "target": "203.0.113.50",
	})
	if code != 200 {
		t.Fatalf("dispatch: %d %v", code, out)
	}
	aid, _ := out["action_id"].(string)
	if aid == "" {
		t.Fatalf("action_id vazio: %v", out)
	}
	// Força expiração no ledger (substitui o registo pelo mesmo id).
	expired := &store.PendingAction{
		ActionID: aid, ClientID: "tenant-a", DecisionID: "dec-cert-1",
		ActionType: "block_ip", Target: "203.0.113.50",
		ExpiresAt: time.Now().Add(-time.Minute).UnixMilli(),
	}
	if err := e.srv.Store().PutPending(context.Background(), expired); err != nil {
		t.Fatal(err)
	}
	before := e.core.rollbacks
	code, out = e.do(t, "GET", "/api/v1/actions/pending", resp, nil)
	if code != 200 {
		t.Fatalf("pending: %d %v", code, out)
	}
	acts, _ := out["actions"].([]any)
	for _, a := range acts {
		m, _ := a.(map[string]any)
		if m["action_id"] == aid && m["rolled_back"] != true {
			t.Fatalf("ação vencida continua pendente: %v", m)
		}
	}
	if e.core.rollbacks <= before {
		t.Fatal("ExpireDue não propagou RollbackAction ao Core")
	}
}

// TestPrompt5CertKillSwitchMarksReturnedIDs: kill-switch por decision_id
// (sem action_id no pedido) marca o ledger local com os ids do Core.
func TestPrompt5CertKillSwitchMarksReturnedIDs(t *testing.T) {
	e := newEnv(t)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	resp := e.token(t, "resp1", "tenant-a", auth.RoleIncidentResponder, true)

	code, out := e.do(t, "POST", "/api/v1/actions", resp, map[string]any{
		"decision_id": "dec-cert-2", "action_type": "block_ip", "target": "203.0.113.51",
	})
	if code != 200 {
		t.Fatalf("dispatch: %d %v", code, out)
	}
	aid, _ := out["action_id"].(string)
	if aid == "" {
		t.Fatalf("action_id vazio: %v", out)
	}
	// mockCore.RollbackAction devolve sempre ActionIds=["act-1"]; alinha o
	// ledger local ao id que o mock devolve para a asserção ser sobre o
	// mecanismo (ids devolvidos → MarkRolledBack), não sobre o mock.
	if err := e.srv.Store().PutPending(context.Background(), &store.PendingAction{
		ActionID: "act-1", ClientID: "tenant-a", DecisionID: "dec-cert-2",
		ActionType: "block_ip", Target: "203.0.113.51",
		ExpiresAt: time.Now().Add(time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}
	code, out = e.do(t, "POST", "/api/v1/kill-switch", admin, map[string]any{
		"decision_id": "dec-cert-2", "reason": "cert p5",
	})
	if code != 200 {
		t.Fatalf("kill-switch: %d %v", code, out)
	}
	code, out = e.do(t, "GET", "/api/v1/actions/pending", resp, nil)
	if code != 200 {
		t.Fatalf("pending: %d %v", code, out)
	}
	acts, _ := out["actions"].([]any)
	found := false
	for _, a := range acts {
		m, _ := a.(map[string]any)
		if m["action_id"] == "act-1" {
			found = true
			if m["rolled_back"] != true {
				t.Fatalf("act-1 não marcado rolled_back após kill-switch: %v", m)
			}
		}
	}
	if !found {
		t.Fatalf("act-1 ausente do ledger: %v", acts)
	}
}
