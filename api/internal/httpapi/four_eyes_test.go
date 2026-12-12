package httpapi

// Testes do Prompt 2: 4-olhos em duas etapas, sessão cookie/CSRF e users.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fcf/api/internal/auth"
)

// doCookie executa um pedido com cookies (sessão) e header CSRF opcional.
func (e *env) doCookie(t *testing.T, method, path string, cookies []*http.Cookie, csrf string, body any) (int, map[string]any, http.Header) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	rec := httptest.NewRecorder()
	e.srv.Handler().ServeHTTP(rec, req)
	var out map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&out)
	return rec.Code, out, rec.Header()
}

func TestFourEyesTwoStepFlow(t *testing.T) {
	e := newEnv(t)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, true)
	second := e.token(t, "legal1", "tenant-a", auth.RoleLegalApprover, true)
	secondNoMFA := e.token(t, "legal2", "tenant-a", auth.RoleLegalApprover, false)
	otherTenant := e.token(t, "legal-b", "tenant-b", auth.RoleLegalApprover, true)

	code, appr := e.do(t, "POST", "/api/v1/approvals", soc, map[string]any{
		"action_type": "fingerprint_attacker_infra", "target": "203.0.113.9", "case_id": "case-7",
	})
	if code != 201 || appr["status"] != "pending" {
		t.Fatalf("criar pending: %d %v", code, appr)
	}
	id := appr["id"].(string)

	// 1) auto-aprovação pelo requester → 403
	if code, _ := e.do(t, "POST", "/api/v1/approvals/"+id+"/confirm", soc, nil); code != 403 {
		t.Fatalf("auto-confirmação: esperado 403, obtido %d", code)
	}
	// 2) segundo aprovador SEM MFA → 403
	if code, _ := e.do(t, "POST", "/api/v1/approvals/"+id+"/confirm", secondNoMFA, nil); code != 403 {
		t.Fatalf("confirmação sem MFA: esperado 403, obtido %d", code)
	}
	// 3) outro tenant → 404
	if code, _ := e.do(t, "POST", "/api/v1/approvals/"+id+"/confirm", otherTenant, nil); code != 404 {
		t.Fatalf("cross-tenant: esperado 404, obtido %d", code)
	}
	// continua pending na fila
	code, queue := e.do(t, "GET", "/api/v1/approvals", second, nil)
	if code != 200 {
		t.Fatalf("fila pending: %d %v", code, queue)
	}
	items, _ := queue["approvals"].([]any)
	if len(items) != 1 {
		t.Fatalf("esperada 1 aprovação pendente, obtido %v", queue)
	}
	// 4) confirmação válida por 2.ª identidade distinta → approved
	code, confirmed := e.do(t, "POST", "/api/v1/approvals/"+id+"/confirm", second, nil)
	if code != 200 || confirmed["status"] != "approved" || confirmed["confirmer_subject"] != "legal1" {
		t.Fatalf("confirmação válida: %d %v", code, confirmed)
	}
	// 5) reconfirmar → 409
	if code, _ := e.do(t, "POST", "/api/v1/approvals/"+id+"/confirm", second, nil); code != 409 {
		t.Fatalf("reconfirmação: esperado 409, obtido %d", code)
	}
}

func TestPendingApprovalDoesNotUnlockLegalGate(t *testing.T) {
	e := newEnv(t)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "auto_contain")
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, false)
	legalRole := e.token(t, "legal1", "tenant-a", auth.RoleLegalApprover, false)
	code, appr := e.do(t, "POST", "/api/v1/approvals", soc, map[string]any{
		"action_type": "fingerprint_attacker_infra", "target": "203.0.113.9", "case_id": "case-7",
	})
	if code != 201 {
		t.Fatalf("pending: %d %v", code, appr)
	}
	code, issued := e.do(t, "POST", "/api/v1/legal/tokens", legalRole, map[string]any{
		"case_id": "case-7", "jurisdiction": "PT-PT", "techniques": []string{"fingerprint_attacker_infra"},
		"scope_allowlist": []string{"203.0.113.0/24"}, "approval_id": appr["id"],
		"ttl_seconds": 3600,
	})
	if code != 201 {
		t.Fatalf("token: %d %v", code, issued)
	}
	code, _ = e.do(t, "POST", "/api/v1/actions", soc, map[string]any{
		"decision_id": "d1", "action_type": "fingerprint_attacker_infra", "target": "203.0.113.9",
		"legal_token": issued["token"], "approval_id": appr["id"],
	})
	if code != 403 {
		t.Fatalf("pending não pode desbloquear gate: esperado 403, obtido %d", code)
	}
	if e.core.actions != 0 {
		t.Fatal("Core despachou com aprovação pending")
	}
}

func TestSessionCookieAndCSRF(t *testing.T) {
	e := newEnv(t)
	tok := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, true)
	code, created, hdr := e.doCookie(t, "POST", "/api/v1/auth/session", nil, "", map[string]any{"access_token": tok})
	if code != 201 {
		t.Fatalf("criar sessão: %d %v", code, created)
	}
	if _, leaked := created["token"]; leaked {
		t.Fatal("resposta da sessão não deve conter o JWT")
	}
	cookies := (&http.Response{Header: hdr}).Cookies()
	var sid, csrf string
	for _, c := range cookies {
		if c.Name == sessionCookieName {
			sid = c.Value
			if !c.HttpOnly {
				t.Fatal("cookie de sessão deve ser HttpOnly")
			}
			if c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("SameSite deve ser Strict, obtido %v", c.SameSite)
			}
		}
		if c.Name == csrfCookieName {
			csrf = c.Value
		}
	}
	if sid == "" || csrf == "" {
		t.Fatalf("cookies de sessão/CSRF ausentes: %v", cookies)
	}
	code, sess, _ := e.doCookie(t, "GET", "/api/v1/auth/session", cookies, "", nil)
	if code != 200 || sess["subject"] != "soc1" {
		t.Fatalf("GET sessão: %d %v", code, sess)
	}
	code, _, _ = e.doCookie(t, "PUT", "/api/v1/posture", cookies, "", map[string]any{"automation_level": "observe"})
	if code != 401 {
		t.Fatalf("mutação sem CSRF: esperado 401, obtido %d", code)
	}
	code, out, _ := e.doCookie(t, "PUT", "/api/v1/posture", cookies, csrf, map[string]any{"automation_level": "observe"})
	if code != 200 {
		t.Fatalf("mutação com CSRF: esperado 200, obtido %d %v", code, out)
	}
	code, _, _ = e.doCookie(t, "DELETE", "/api/v1/auth/session", cookies, "", nil)
	if code != 200 {
		t.Fatalf("logout: %d", code)
	}
	code, _, _ = e.doCookie(t, "GET", "/api/v1/auth/session", cookies, "", nil)
	if code != 401 {
		t.Fatalf("sessão pós-logout: esperado 401, obtido %d", code)
	}
}

func TestUsersAdminMFAGate(t *testing.T) {
	e := newEnv(t)
	adminMFA := e.token(t, "admin1", "tenant-a", auth.RoleAdmin, true)
	adminNoMFA := e.token(t, "admin2", "tenant-a", auth.RoleAdmin, false)
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, true)

	if code, _ := e.do(t, "PUT", "/api/v1/users", soc, map[string]any{"sub": "x", "role": "viewer"}); code != 403 {
		t.Fatalf("não-admin: esperado 403, obtido %d", code)
	}
	if code, _ := e.do(t, "PUT", "/api/v1/users", adminNoMFA, map[string]any{"sub": "x", "role": "viewer"}); code != 403 {
		t.Fatalf("admin sem MFA: esperado 403, obtido %d", code)
	}
	code, created := e.do(t, "PUT", "/api/v1/users", adminMFA, map[string]any{"sub": "marta.legal@org", "role": "legal_approver", "mfa": true})
	if code != 201 || created["sub"] != "marta.legal@org" {
		t.Fatalf("upsert user: %d %v", code, created)
	}
	code, list := e.do(t, "GET", "/api/v1/users", adminMFA, nil)
	if code != 200 {
		t.Fatalf("list users: %d %v", code, list)
	}
	users, _ := list["users"].([]any)
	if len(users) != 1 {
		t.Fatalf("esperado 1 utilizador, obtido %v", list)
	}
	code, _ = e.do(t, "DELETE", "/api/v1/users?sub="+created["sub"].(string), adminMFA, nil)
	if code != 200 {
		t.Fatalf("delete user: %d", code)
	}
}

