package licensing

import (
	"crypto/ed25519"
	"testing"
	"time"
)

func testKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func validClaims(now int64) Claims {
	return Claims{
		LicenseID: "lic-1", ClientID: "tenant-a", PlanCode: "pro",
		Modules:   []string{ModuleCoreDefense, ModuleDeception},
		MaxAgents: 100, AuditDays: 730, ForensicsDays: 180,
		Edition: EditionStandardB2B, IssuedAtMs: now - 1000,
		ExpiresAtMs: now + 3600_000, Issuer: "fcf",
	}
}

func TestIssueVerifyRoundtrip(t *testing.T) {
	pub, priv := testKeys(t)
	now := time.Now()
	tok, err := Issue(priv, validClaims(now.UnixMilli()))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Verify(pub, tok, "tenant-a", now)
	if err != nil {
		t.Fatal(err)
	}
	if c.PlanCode != "pro" || c.ClientID != "tenant-a" {
		t.Fatalf("claims inesperados: %+v", c)
	}
	// Outro tenant não aceita a licença.
	if _, err := Verify(pub, tok, "tenant-b", now); err == nil {
		t.Error("licença de outro tenant devia falhar")
	}
	// Expirada falha.
	if _, err := Verify(pub, tok, "tenant-a", now.Add(48*time.Hour)); err == nil {
		t.Error("licença expirada devia falhar")
	}
	// Chave errada falha.
	pub2, _ := testKeys(t)
	if _, err := Verify(pub2, tok, "tenant-a", now); err == nil {
		t.Error("chave pública errada devia falhar")
	}
}

func TestIssueFailClosed(t *testing.T) {
	if _, err := Issue(nil, validClaims(time.Now().UnixMilli())); err == nil {
		t.Error("Issue sem chave devia falhar (fail-closed)")
	}
	if _, err := Issue(ed25519.PrivateKey{1, 2, 3}, validClaims(time.Now().UnixMilli())); err == nil {
		t.Error("Issue com chave curta devia falhar")
	}
	bad := validClaims(time.Now().UnixMilli())
	bad.ClientID = ""
	_, priv := testKeys(t)
	if _, err := Issue(priv, bad); err == nil {
		t.Error("Issue sem client_id devia falhar")
	}
}

func TestEditionGate(t *testing.T) {
	cases := map[string]bool{
		"standard_b2b":         false,
		"enterprise_defense":   true,
		"authorized_gov":       true,
		"":                     false,
		"STANDARD_B2B":         false,
		" Enterprise_Defense ": true,
		"desconhecida":         false,
	}
	for in, want := range cases {
		if got := EditionAllowsHackBack(in); got != want {
			t.Errorf("EditionAllowsHackBack(%q)=%v, quero %v", in, got, want)
		}
	}
	if NormalizeEdition("zzz") != "" {
		t.Error("edição inválida deve normalizar para vazio")
	}
	if NormalizeEdition("") != EditionStandardB2B {
		t.Error("vazio deve mapear para standard_b2b")
	}
}

func TestPlanCatalogAndModules(t *testing.T) {
	cat := Catalog()
	if !cat["standard"].HasModule(ModuleCoreDefense) {
		t.Error("standard deve ter core_defense")
	}
	if cat["standard"].HasModule(ModuleDeception) {
		t.Error("standard não deve ter deception")
	}
	if !cat["pro"].HasModule(ModuleDeception) || !cat["pro"].HasModule(ModuleMLScoring) {
		t.Error("pro deve ter deception+ml_scoring")
	}
	if !cat["enterprise"].HasModule(ModuleForensicsPro) {
		t.Error("enterprise deve ter forensics_pro")
	}
	var empty Plan
	if empty.HasModule(ModuleCoreDefense) {
		t.Error("plan vazio não tem módulos")
	}
	p := DefaultPlan("t1")
	if p.Code != "standard" || p.ClientID != "t1" {
		t.Fatalf("DefaultPlan errado: %+v", p)
	}
	expired := Plan{ExpiresAtMs: 1}
	if !expired.Expired(time.Now()) {
		t.Error("plano com expiração passada deve estar expirado")
	}
}
