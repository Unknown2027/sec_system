package httpapi

import (
	"errors"
	"testing"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/coreclient"
	corepb "github.com/fcf/api/internal/corepb"
)

func (e *env) auditHas(t *testing.T, e_action string) bool {
	t.Helper()
	entries, err := e.srv.Store().AuditLog(t.Context(), "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range entries {
		if a.Action == e_action {
			return true
		}
	}
	return false
}

// TestSyncAfterMutations: PUT posture, PUT optins, POST protected-assets e
// POST canary disparam SyncTenantPolicy com snapshot do tenant (INV-1/INV-5).
func TestSyncAfterMutations(t *testing.T) {
	e := newEnv(t)
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)

	code, _ := e.do(t, "PUT", "/api/v1/posture", admin, map[string]any{"automation_level": "auto_contain"})
	if code != 200 {
		t.Fatalf("posture: %d", code)
	}
	if len(e.core.syncs) != 1 {
		t.Fatalf("syncs apos posture: %d", len(e.core.syncs))
	}
	pol := e.core.syncs[0].GetPolicy()
	if pol.GetClientId() != "tenant-a" || pol.GetAutomationLevel() != "auto_contain" || pol.GetRevision() != 0 {
		t.Fatalf("snapshot posture inesperado: %+v", pol)
	}
	if !e.auditHas(t, "policy_sync_ok") {
		t.Fatal("audit policy_sync_ok ausente apos posture")
	}

	code, _ = e.do(t, "PUT", "/api/v1/optins/ueba", admin, map[string]any{"enabled": true, "consent_record_ref": "consent-doc-123"})
	if code != 200 {
		t.Fatalf("optin ueba: %d", code)
	}
	if len(e.core.syncs) != 2 {
		t.Fatalf("syncs apos optin: %d", len(e.core.syncs))
	}
	pol = e.core.syncs[1].GetPolicy()
	if pol.GetUeba() == nil || !pol.GetUeba().GetEnabled() {
		t.Fatalf("optin deve ser enviado como guardado (Core normaliza): %+v", pol.GetUeba())
	}
	if pol.GetDlp() == nil || pol.GetDlp().GetEnabled() {
		t.Fatalf("modulo ausente deve ir zero-value fail-closed: %+v", pol.GetDlp())
	}

	code, _ = e.do(t, "POST", "/api/v1/protected-assets", admin, map[string]any{"asset": "dc01.corp"})
	if code != 200 {
		t.Fatalf("protected: %d", code)
	}
	if len(e.core.syncs) != 3 {
		t.Fatalf("syncs apos protected: %d", len(e.core.syncs))
	}
	found := false
	for _, a := range e.core.syncs[2].GetPolicy().GetProtectedAssets() {
		if a == "dc01.corp" {
			found = true
		}
	}
	if !found {
		t.Fatalf("protegido ausente no snapshot: %v", e.core.syncs[2].GetPolicy().GetProtectedAssets())
	}

	code, out := e.do(t, "POST", "/api/v1/canaries", admin, map[string]any{"kind": "tarpit_port", "target": "9999", "active": true})
	if code != 201 {
		t.Fatalf("canary: %d %v", code, out)
	}
	if len(e.core.syncs) != 4 {
		t.Fatalf("syncs apos canary: %d", len(e.core.syncs))
	}
	pol = e.core.syncs[3].GetPolicy()
	if pol.GetDeception() == nil || !pol.GetDeception().GetEnabled() || !pol.GetDeception().GetTarpit() {
		t.Fatalf("deception/tarpit derivados do canary ativo: %+v", pol.GetDeception())
	}
	if len(pol.GetDeception().GetTarpitPorts()) != 1 || pol.GetDeception().GetTarpitPorts()[0] != 9999 {
		t.Fatalf("tarpit_ports esperado [9999]: %v", pol.GetDeception().GetTarpitPorts())
	}
}

// TestSyncFailureDoesNotMaskMutation: Core em erro => mutacao 200 + audit policy_sync_failed.
func TestSyncFailureDoesNotMaskMutation(t *testing.T) {
	e := newEnv(t)
	e.core.syncErr = errors.New("core unreachable")
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	code, _ := e.do(t, "PUT", "/api/v1/posture", admin, map[string]any{"automation_level": "dry_run"})
	if code != 200 {
		t.Fatalf("mutacao deve responder 200 mesmo com sync falhado: %d", code)
	}
	if !e.auditHas(t, "policy_sync_failed") {
		t.Fatal("audit policy_sync_failed ausente")
	}
}

// TestListAgentsTenantScoped: inventario filtrado por tenant + cross-tenant 403.
func TestListAgentsTenantScoped(t *testing.T) {
	e := newEnv(t)
	e.core.agents = []*corepb.AgentInfo{
		{AgentId: "ag-a1", ClientId: "tenant-a", Os: "linux", Version: "0.1", Status: "online",
			Sensors: map[string]string{"ueba": "enabled"}, LastSeenMs: 123, RegisteredAtMs: 100, PolicyRevision: 3},
		{AgentId: "ag-b1", ClientId: "tenant-b", Os: "windows", Version: "0.1", Status: "online"},
	}
	tokA := e.token(t, "analyst-a", "tenant-a", auth.RoleSOCAnalyst, true)
	code, out := e.do(t, "GET", "/api/v1/agents", tokA, nil)
	if code != 200 {
		t.Fatalf("agents: %d %v", code, out)
	}
	list, _ := out["agents"].([]any)
	if len(list) != 1 {
		t.Fatalf("esperado 1 agente do tenant-a: %v", out)
	}
	first, _ := list[0].(map[string]any)
	if first["agent_id"] != "ag-a1" || first["client_id"] != "tenant-a" {
		t.Fatalf("agente inesperado: %v", first)
	}
	if e.core.lastListReq == nil || e.core.lastListReq.GetClientId() != "tenant-a" {
		t.Fatalf("ListAgents deve pedir o tenant do chamador")
	}
	code, _ = e.do(t, "GET", "/api/v1/agents?client_id=tenant-b", tokA, nil)
	if code != 403 {
		t.Fatalf("cross-tenant: esperado 403, obtido %d", code)
	}
}
// TestListAgentsOffline502: sem Core (Offline) => 502 fail-closed + audit.
func TestListAgentsOffline502(t *testing.T) {
	e := newEnv(t)
	e.srv.cfg.Core = coreclient.Offline{}
	viewer := e.token(t, "v1", "tenant-a", auth.RoleViewer, false)
	code, out := e.do(t, "GET", "/api/v1/agents", viewer, nil)
	if code != 502 {
		t.Fatalf("offline: esperado 502, obtido %d %v", code, out)
	}
	if !e.auditHas(t, "agents_list_failed") {
		t.Fatal("audit agents_list_failed ausente")
	}
}

// TestListAgentsCoreError502: erro do Core => 502 fail-closed.
func TestListAgentsCoreError502(t *testing.T) {
	e := newEnv(t)
	e.core.listErr = errors.New("grpc unavailable")
	tok := e.token(t, "s1", "tenant-a", auth.RoleSOCAnalyst, true)
	code, _ := e.do(t, "GET", "/api/v1/agents", tok, nil)
	if code != 502 {
		t.Fatalf("erro core: esperado 502, obtido %d", code)
	}
}

// TestCanaryInactiveNoDeception: canary inativo nao ativa deception no snapshot.
func TestCanaryInactiveNoDeception(t *testing.T) {
	e := newEnv(t)
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	code, _ := e.do(t, "POST", "/api/v1/canaries", admin, map[string]any{"kind": "canary_file", "target": "/tmp/x", "active": false})
	if code != 201 {
		t.Fatalf("canary inativo: %d", code)
	}
	pol := e.core.syncs[len(e.core.syncs)-1].GetPolicy()
	if pol.GetDeception() != nil && pol.GetDeception().GetEnabled() {
		t.Fatalf("canary inativo nao deve ativar deception: %+v", pol.GetDeception())
	}
}


