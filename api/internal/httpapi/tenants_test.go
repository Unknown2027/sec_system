package httpapi

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/licensing"
	"github.com/fcf/api/internal/store"
)

// newLicensingEnv: env com provisionamento + chaves de licença (Prompt 12).
func newLicensingEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	lpriv := ed25519.NewKeyFromSeed(seed)
	lpub := lpriv.Public().(ed25519.PublicKey)
	cfg := e.srv.cfg
	cfg.TenantProvisioningEnabled = true
	cfg.LicensePriv = lpriv
	cfg.LicensePub = lpub
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New licensing: %v", err)
	}
	e.srv = srv
	return e
}

// TestTenantOnboarding: POST /api/v1/tenants cria tenant observe + plano +
// admin inicial + KMS ref + install command; duplicado => 409.
func TestTenantOnboarding(t *testing.T) {
	e := newLicensingEnv(t)
	operator := e.token(t, "op1", "platform", auth.RoleAdmin, true)
	code, out := e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{
		"client_id": "acme-corp", "name": "ACME Lda", "plan_code": "standard",
		"edition": "standard_b2b", "admin_subject": "ciso@acme",
	})
	if code != 201 {
		t.Fatalf("onboarding: esperado 201, obtido %d %v", code, out)
	}
	if out["automation_level"] != "observe" {
		t.Fatalf("novo tenant deve nascer observe: %v", out["automation_level"])
	}
	tn, _ := out["tenant"].(map[string]any)
	if tn == nil || tn["kms_ref"] == nil || !strings.Contains(tn["kms_ref"].(string), "acme-corp") {
		t.Fatalf("kms_ref dedicada em falta: %v", tn)
	}
	if tn["admin_subject"] != "ciso@acme" {
		t.Fatalf("admin inicial errado: %v", tn["admin_subject"])
	}
	if cmd, _ := out["install_command"].(string); !strings.Contains(cmd, "acme-corp") || !strings.Contains(cmd, "fcf-agent") {
		t.Fatalf("install_command sem client/agent: %q", cmd)
	}
	// Postura persistida observe + utilizador admin criado.
	pos, err := e.srv.Store().Posture(context.Background(), "acme-corp")
	if err != nil || pos.AutomationLevel != "observe" {
		t.Fatalf("postura observe não persistida: %+v %v", pos, err)
	}
	users, _ := e.srv.Store().Users(context.Background(), "acme-corp")
	if len(users) == 0 || users[0].Subject != "ciso@acme" || users[0].Role != "admin" {
		t.Fatalf("admin inicial não criado: %+v", users)
	}
	// Duplicado => 409.
	code, _ = e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{"client_id": "acme-corp"})
	if code != 409 {
		t.Fatalf("duplicado: esperado 409, obtido %d", code)
	}
	// Sem MFA => 403.
	noMFA := e.token(t, "op2", "platform", auth.RoleAdmin, false)
	code, _ = e.do(t, "POST", "/api/v1/tenants", noMFA, map[string]any{"client_id": "outra-empresa"})
	if code != 403 {
		t.Fatalf("sem MFA: esperado 403, obtido %d", code)
	}
}

// TestEditionBlocksHackBack: tenant standard_b2b não emite token legal nem
// despacha contra-ofensiva (403 auditado); enterprise_defense passa.
func TestEditionBlocksHackBack(t *testing.T) {
	e := newLicensingEnv(t)
	operator := e.token(t, "op1", "platform", auth.RoleAdmin, true)
	// Tenant B2B padrão.
	code, _ := e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{
		"client_id": "b2b-tenant", "plan_code": "enterprise",
	})
	if code != 201 {
		t.Fatalf("onboard b2b: %d", code)
	}
	b2bLegal := e.token(t, "legal-b2b", "b2b-tenant", auth.RoleLegalApprover, true)
	now := time.Now().UnixMilli()
	code, out := e.do(t, "POST", "/api/v1/legal/tokens", b2bLegal, map[string]any{
		"case_id": "c1", "jurisdiction": "PT", "techniques": []string{"trace_c2_origin"},
		"scope_allowlist": []string{"203.0.113.0/24"},
		"expires_at_ms":   now + 3600_000,
	})
	if code != 403 {
		t.Fatalf("standard_b2b token legal: esperado 403, obtido %d %v", code, out)
	}
	// Tenant enterprise_defense: emissão passa (gate jurídico normal).
	code, _ = e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{
		"client_id": "gov-tenant", "plan_code": "enterprise", "edition": "enterprise_defense",
	})
	if code != 201 {
		t.Fatalf("onboard gov: %d", code)
	}
	govLegal := e.token(t, "legal-gov", "gov-tenant", auth.RoleLegalApprover, true)
	code, out = e.do(t, "POST", "/api/v1/legal/tokens", govLegal, map[string]any{
		"case_id": "c1", "jurisdiction": "PT", "techniques": []string{"trace_c2_origin"},
		"scope_allowlist": []string{"203.0.113.0/24"},
		"expires_at_ms":   now + 3600_000,
	})
	if code != 201 {
		t.Fatalf("enterprise_defense token legal: esperado 201, obtido %d %v", code, out)
	}
}

// TestModuleGates: plano standard (enforced) bloqueia Deception (canary) e
// Forensics Pro (export); plano enterprise permite.
func TestModuleGates(t *testing.T) {
	e := newLicensingEnv(t)
	operator := e.token(t, "op1", "platform", auth.RoleAdmin, true)
	code, _ := e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{
		"client_id": "std-tenant", "plan_code": "standard",
	})
	if code != 201 {
		t.Fatalf("onboard std: %d", code)
	}
	admin := e.token(t, "adm1", "std-tenant", auth.RoleAdmin, true)
	code, out := e.do(t, "POST", "/api/v1/canaries", admin, map[string]any{
		"kind": "canary", "target": "host-1", "active": true,
	})
	if code != 403 {
		t.Fatalf("canary sem módulo deception: esperado 403, obtido %d %v", code, out)
	}
	inv := e.token(t, "inv1", "std-tenant", auth.RoleForensicInvestigator, true)
	code, _ = e.do(t, "POST", "/api/v1/forensics/export", inv, map[string]any{"reason": "teste"})
	if code != 403 {
		t.Fatalf("export sem forensics_pro: esperado 403, obtido %d", code)
	}
	// Upgrade para enterprise via PUT plan (operador).
	code, out = e.do(t, "PUT", "/api/v1/tenants/std-tenant/plan", operator, map[string]any{
		"plan_code": "enterprise",
	})
	if code != 200 {
		t.Fatalf("put plan enterprise: %d %v", code, out)
	}
	code, _ = e.do(t, "POST", "/api/v1/canaries", admin, map[string]any{
		"kind": "canary", "target": "host-1", "active": true,
	})
	if code != 201 {
		t.Fatalf("canary com deception: esperado 201, obtido %d", code)
	}
}

// TestLicenseIssueVerify: emissão Ed25519 + verificação offline.
func TestLicenseIssueVerify(t *testing.T) {
	e := newLicensingEnv(t)
	operator := e.token(t, "op1", "platform", auth.RoleAdmin, true)
	code, _ := e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{
		"client_id": "lic-tenant", "plan_code": "pro",
	})
	if code != 201 {
		t.Fatalf("onboard: %d", code)
	}
	admin := e.token(t, "adm1", "lic-tenant", auth.RoleAdmin, true)
	code, out := e.do(t, "POST", "/api/v1/tenants/lic-tenant/license", admin, map[string]any{
		"ttl_seconds": 86400,
	})
	if code != 201 {
		t.Fatalf("issue license: esperado 201, obtido %d %v", code, out)
	}
	tok, _ := out["token"].(string)
	if tok == "" {
		t.Fatalf("token vazio: %v", out)
	}
	claims, err := licensing.Verify(e.srv.cfg.LicensePub, tok, "lic-tenant", time.Now())
	if err != nil {
		t.Fatalf("verify offline: %v", err)
	}
	if claims.PlanCode != "pro" || !claims.ToPlan().HasModule(licensing.ModuleDeception) {
		t.Fatalf("claims inesperadas: %+v", claims)
	}
}

// TestExecutiveReport: agrega incidentes/agentes/consent/cadeia.
func TestExecutiveReport(t *testing.T) {
	e := newLicensingEnv(t)
	operator := e.token(t, "op1", "platform", auth.RoleAdmin, true)
	code, _ := e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{
		"client_id": "rep-tenant", "plan_code": "pro",
	})
	if code != 201 {
		t.Fatalf("onboard: %d", code)
	}
	now := time.Now().UnixMilli()
	for i, st := range []string{"contained", "resolved", "open"} {
		_, _ = e.srv.Store().PutIncident(context.Background(), &store.Incident{
			ID: "inc-rep", ClientID: "rep-tenant", Title: "teste",
			Severity: 2, Status: st, Host: "dc01",
			CreatedAtMs: now - int64((i+1)*3600_000), UpdatedAtMs: now,
		})
	}
	admin := e.token(t, "adm1", "rep-tenant", auth.RoleAdmin, true)
	code, out := e.do(t, "GET", "/api/v1/reports/executive", admin, nil)
	if code != 200 {
		t.Fatalf("report: esperado 200, obtido %d %v", code, out)
	}
	incs, _ := out["incidents"].(map[string]any)
	if incs == nil || incs["total"] == nil {
		t.Fatalf("report sem incidentes: %v", out)
	}
	if out["edition"] != "standard_b2b" {
		t.Fatalf("edition esperada standard_b2b: %v", out["edition"])
	}
	// Cross-tenant recusado.
	other := e.token(t, "adm2", "outro", auth.RoleAdmin, true)
	code, _ = e.do(t, "GET", "/api/v1/reports/executive?client_id=rep-tenant", other, nil)
	if code != 403 {
		t.Fatalf("report cross-tenant: esperado 403, obtido %d", code)
	}
}

// TestTenantOnboardingDisabled: sem opt-in env, provisionamento recusa.
func TestTenantOnboardingDisabled(t *testing.T) {
	e := newEnv(t) // provisioning desligado por defeito
	operator := e.token(t, "op1", "platform", auth.RoleAdmin, true)
	code, _ := e.do(t, "POST", "/api/v1/tenants", operator, map[string]any{"client_id": "acme-corp"})
	if code != 403 {
		t.Fatalf("provisionamento desligado: esperado 403, obtido %d", code)
	}
}
