package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/coreclient"
	corepb "github.com/fcf/api/internal/corepb"
)

var _ coreclient.Client = (*mockCore)(nil)

// mockCore regista as chamadas e devolve sucesso (dry-run do Core).
type mockCore struct {
	actions    int
	lastAction string
	lastTarget string
	rollbacks  int
	byCase     string
	// Prompt 3: estado de sync/inventário para testes.
	syncs        []*corepb.SyncTenantPolicyRequest
	syncRevision map[string]uint64
	syncErr      error
	agents       []*corepb.AgentInfo
	listErr      error
	lastListReq  *corepb.ListAgentsRequest
}

func (m *mockCore) RequestContainmentAction(_ context.Context, in *corepb.ContainmentActionRequest) (*corepb.ActionPlanResult, error) {
	m.actions++
	m.lastAction = in.GetActionType()
	m.lastTarget = in.GetTarget()
	ref := ""
	if in.GetActionType() == "capture_forensic_snapshot" {
		ref = "forensic:test-1"
	}
	return &corepb.ActionPlanResult{ActionId: fmt.Sprintf("act-%d", m.actions), Status: "dry_run_recorded", ClientId: in.GetClientId(), ForensicRef: ref, Reversible: true}, nil
}
func (m *mockCore) RollbackAction(_ context.Context, in *corepb.RollbackRequest) (*corepb.RollbackResult, error) {
	m.rollbacks++
	m.byCase = in.GetCaseId()
	return &corepb.RollbackResult{Status: "rollback_recorded", RolledBack: 1, ActionIds: []string{"act-1"}}, nil
}

// SyncTenantPolicy (Prompt 3): atribui revision=0 -> vigente+1 por tenant.
func (m *mockCore) SyncTenantPolicy(_ context.Context, in *corepb.SyncTenantPolicyRequest) (*corepb.SyncTenantPolicyResponse, error) {
	if m.syncErr != nil {
		return nil, m.syncErr
	}
	m.syncs = append(m.syncs, in)
	if m.syncRevision == nil {
		m.syncRevision = map[string]uint64{}
	}
	pol := in.GetPolicy()
	rev := pol.GetRevision()
	if rev == 0 {
		rev = m.syncRevision[pol.GetClientId()] + 1
	}
	m.syncRevision[pol.GetClientId()] = rev
	return &corepb.SyncTenantPolicyResponse{Status: "synced", Revision: rev, Detail: "mock"}, nil
}

// ListAgents (Prompt 3): devolve o inventário mock filtrado por tenant.
func (m *mockCore) ListAgents(_ context.Context, in *corepb.ListAgentsRequest) (*corepb.ListAgentsResponse, error) {
	if m.listErr != nil {
		return nil, m.listErr
	}
	m.lastListReq = in
	out := make([]*corepb.AgentInfo, 0, len(m.agents))
	for _, a := range m.agents {
		if in.GetClientId() == "" || a.GetClientId() == in.GetClientId() {
			out = append(out, a)
		}
	}
	return &corepb.ListAgentsResponse{Agents: out}, nil
}

type env struct {
	srv    *Server
	core   *mockCore
	secret []byte
	pub    ed25519.PublicKey
	priv   ed25519.PrivateKey
	dir    string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	dir := t.TempDir()
	// Fixture forense: dois tenants no mesmo JSONL do Core.
	line := func(ref, cid string) string {
		return fmt.Sprintf(`{"forensic_ref":%q,"decision_id":"d1","client_id":%q,"target":"10.0.0.5","src_ip":"1.2.3.4","src_port":"1","timestamp_utc_ms":"1","evidence_hash_sha256":"abc"}`, ref, cid)
	}
	os.WriteFile(filepath.Join(dir, "forensic_requests.jsonl"), []byte(line("forensic:a", "tenant-a")+"\n"+line("forensic:b", "tenant-b")+"\n"), 0o600)
	e := &env{secret: []byte("test-jwt-secret"), pub: priv.Public().(ed25519.PublicKey), priv: priv, dir: dir}
	e.core = &mockCore{}
	srv, err := New(Config{
		JWTSecret: e.secret, AuthHS256Dev: true, LegalPub: e.pub, LegalPriv: e.priv,
		CoreHMACKey: []byte("test-core-key"), Core: e.core, ForensicsDir: dir,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.srv = srv
	return e
}
func (e *env) token(t *testing.T, sub, client string, role auth.Role, mfa bool) string {
	tok, err := auth.SignToken(e.secret, auth.Claims{Subject: sub, ClientID: client, Role: role, MFA: mfa})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}
func (e *env) do(t *testing.T, method, path, tok string, body any) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&out)
	return rec.Code, out
}

// TestClientIsolation: tenant-a nunca lê/escreve dados de tenant-b.
func TestClientIsolation(t *testing.T) {
	e := newEnv(t)
	tokA := e.token(t, "analyst-a", "tenant-a", auth.RoleSOCAnalyst, true)
	code, _ := e.do(t, "PUT", "/api/v1/posture", tokA, map[string]any{"client_id": "tenant-b", "automation_level": "auto_contain"})
	if code != 403 {
		t.Fatalf("posture cross-tenant: esperado 403, obtido %d", code)
	}
	code, _ = e.do(t, "GET", "/api/v1/optins?client_id=tenant-b", tokA, nil)
	if code != 403 {
		t.Fatalf("optins cross-tenant: esperado 403, obtido %d", code)
	}
	tokF := e.token(t, "inv-a", "tenant-a", auth.RoleForensicInvestigator, true)
	code, out := e.do(t, "GET", "/api/v1/forensics/cases", tokF, nil)
	if code != 200 {
		t.Fatalf("forensics/cases: %d %v", code, out)
	}
	cases, _ := out["cases"].([]any)
	if len(cases) != 1 {
		t.Fatalf("esperado 1 caso do tenant-a, obtido %d (%v)", len(cases), out)
	}
}

// TestProtectedAssetBlocked: ação contra ativo crítico nunca é despachada.
func TestProtectedAssetBlocked(t *testing.T) {
	e := newEnv(t)
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	code, _ := e.do(t, "POST", "/api/v1/protected-assets", admin, map[string]any{"asset": "dc01.corp"})
	if code != 200 {
		t.Fatalf("adicionar protegido: %d", code)
	}
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	resp := e.token(t, "resp1", "tenant-a", auth.RoleIncidentResponder, false)
	code, _ = e.do(t, "POST", "/api/v1/actions", resp, map[string]any{
		"decision_id": "dec-1", "action_type": "isolate_endpoint", "target": "dc01.corp",
	})
	if code != 403 {
		t.Fatalf("ativo protegido: esperado 403, obtido %d", code)
	}
	if e.core.actions != 0 {
		t.Fatal("ação contra ativo protegido foi despachada ao Core")
	}
}

// TestLegalGateFourEyes: contra-ofensiva exige token válido + 4 olhos em
// duas etapas (pending -> confirm por 2.ª identidade com MFA).
func TestLegalGateFourEyes(t *testing.T) {
	e := newEnv(t)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, false)
	legalRole := e.token(t, "legal1", "tenant-a", auth.RoleLegalApprover, true)
	target := "203.0.113.9"
	act := "fingerprint_attacker_infra"
	code, _ := e.do(t, "POST", "/api/v1/actions", soc, map[string]any{
		"decision_id": "dec-9", "action_type": act, "target": target,
	})
	if code != 403 {
		t.Fatalf("sem token legal: esperado 403, obtido %d", code)
	}
	// Auto-aprovação declarada no JSON: rejeitada (400).
	code, _ = e.do(t, "POST", "/api/v1/approvals", soc, map[string]any{
		"action_type": act, "target": target, "case_id": "case-7",
		"approvers": []string{"soc1"}, "roles": []string{"soc_analyst"},
	})
	if code != 400 {
		t.Fatalf("approvers declarados: esperado 400, obtido %d", code)
	}
	// Etapa 1: cria pending vinculado ao requester.
	code, appr := e.do(t, "POST", "/api/v1/approvals", soc, map[string]any{
		"action_type": act, "target": target, "case_id": "case-7",
	})
	if code != 201 || appr["status"] != "pending" || appr["requester_subject"] != "soc1" {
		t.Fatalf("etapa 1 pending: esperado 201/status=pending, obtido %d %v", code, appr)
	}
	// O próprio requester não pode confirmar (403).
	code, _ = e.do(t, "POST", "/api/v1/approvals/"+appr["id"].(string)+"/confirm", soc, nil)
	if code != 403 {
		t.Fatalf("auto-confirmação: esperado 403, obtido %d", code)
	}
	// Etapa 2: segunda identidade distinta (legal1, MFA) confirma.
	code, confirmed := e.do(t, "POST", "/api/v1/approvals/"+appr["id"].(string)+"/confirm", legalRole, nil)
	if code != 200 || confirmed["status"] != "approved" || confirmed["confirmer_subject"] != "legal1" {
		t.Fatalf("confirmação 2º aprovador: esperado 200/approved, obtido %d %v", code, confirmed)
	}
	appr = confirmed
	now := time.Now().UnixMilli()
	code, issued := e.do(t, "POST", "/api/v1/legal/tokens", legalRole, map[string]any{
		"case_id": "case-7", "jurisdiction": "PT-PT", "techniques": []string{act},
		"scope_allowlist": []string{"203.0.113.0/24"},
		"not_before_ms":   now - 1000, "expires_at_ms": now + 3600_000,
		"approval_id": appr["id"],
	})
	if code != 201 {
		t.Fatalf("emitir token legal: %d %v", code, issued)
	}
	tok := issued["token"].(string)
	code, out := e.do(t, "POST", "/api/v1/actions", soc, map[string]any{
		"decision_id": "dec-9", "action_type": act, "target": target,
		"legal_token": tok, "approval_id": appr["id"],
	})
	if code != 200 {
		t.Fatalf("ação com gate válido: esperado 200, obtido %d %v", code, out)
	}
	if e.core.actions != 1 || e.core.lastAction != act {
		t.Fatalf("não despachou ao Core: %+v", e.core)
	}
}

// TestKillSwitchRevokesAndRollsBack: revoga token e aciona rollback no Core.
func TestKillSwitchRevokesAndRollsBack(t *testing.T) {
	e := newEnv(t)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	legalRole := e.token(t, "legal1", "tenant-a", auth.RoleLegalApprover, false)
	now := time.Now().UnixMilli()
	_, issued := e.do(t, "POST", "/api/v1/legal/tokens", legalRole, map[string]any{
		"case_id": "case-9", "jurisdiction": "PT-PT", "techniques": []string{"trace_c2_origin"},
		"scope_allowlist": []string{"198.51.100.0/24"},
		"not_before_ms":   now - 1000, "expires_at_ms": now + 3600_000,
	})
	claims := issued["claims"].(map[string]any)
	admin := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	code, out := e.do(t, "POST", "/api/v1/kill-switch", admin, map[string]any{
		"case_id": "case-9", "token_id": claims["token_id"], "reason": "teste kill-switch",
	})
	if code != 200 {
		t.Fatalf("kill-switch: %d %v", code, out)
	}
	if e.core.rollbacks != 1 || e.core.byCase != "case-9" {
		t.Fatalf("rollback no Core não acionado: %+v", e.core)
	}
	if !func() bool {
		r, err := e.srv.Store().TokenRevoked(context.Background(), claims["token_id"].(string))
		return err == nil && r
	}() {
		t.Fatal("token legal continua ativo após kill-switch")
	}
}

// TestForensicsRBAC: só forensic_investigator/admin+MFA; viewer/soc negados.
func TestForensicsRBAC(t *testing.T) {
	e := newEnv(t)
	viewer := e.token(t, "v1", "tenant-a", auth.RoleViewer, false)
	code, _ := e.do(t, "GET", "/api/v1/forensics/cases", viewer, nil)
	if code != 403 {
		t.Fatalf("viewer em forensics: esperado 403, obtido %d", code)
	}
	soc := e.token(t, "s1", "tenant-a", auth.RoleSOCAnalyst, true)
	code, _ = e.do(t, "GET", "/api/v1/forensics/verify-chain", soc, nil)
	if code != 403 {
		t.Fatalf("soc em forensics: esperado 403, obtido %d", code)
	}
	adminNoMFA := e.token(t, "adm", "tenant-a", auth.RoleAdmin, false)
	code, _ = e.do(t, "GET", "/api/v1/forensics/cases", adminNoMFA, nil)
	if code != 403 {
		t.Fatalf("admin sem MFA em forensics: esperado 403, obtido %d", code)
	}
	inv := e.token(t, "inv1", "tenant-a", auth.RoleForensicInvestigator, false)
	code, _ = e.do(t, "GET", "/api/v1/forensics/verify-chain", inv, nil)
	if code != 200 {
		t.Fatalf("forensic_investigator verify-chain: esperado 200, obtido %d", code)
	}
	code, _ = e.do(t, "POST", "/api/v1/forensics/export", inv, map[string]any{"reason": ""})
	if code != 400 {
		t.Fatalf("export sem motivo: esperado 400, obtido %d", code)
	}
	code, out := e.do(t, "POST", "/api/v1/forensics/export", inv, map[string]any{"reason": "dossier judicial case-7"})
	if code != 200 || out["bundle_hash_sha256"] == nil {
		t.Fatalf("export: %d %v", code, out)
	}
	if strings.Contains(fmt.Sprint(out), "forensic:b") {
		t.Fatal("bundle do tenant-a contém caso do tenant-b")
	}
}
