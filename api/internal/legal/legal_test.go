package legal

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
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
		TokenID: "ltok-1", CaseID: "case-42", ClientID: "tenant-01",
		Jurisdiction: "PT", Techniques: []string{"trace_c2_origin"},
		ScopeAllowlist: []string{"198.51.100.0/24", "dc01.simlab.local"},
		NotBeforeMs:    now - 1000, ExpiresAtMs: now + 3600_000,
		IssuedBy: "marta.legal@org", ApprovalID: "appr-1",
	}
}

func issue(t *testing.T, priv ed25519.PrivateKey, c Claims) string {
	t.Helper()
	tok, err := Issue(priv, c)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return tok
}

func TestIssueVerifyRoundTrip(t *testing.T) {
	pub, priv := testKeys(t)
	now := time.Now()
	c, err := Verify(pub, issue(t, priv, validClaims(now.UnixMilli())), "tenant-01", now)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if c.CaseID != "case-42" || c.ClientID != "tenant-01" || c.TokenID != "ltok-1" {
		t.Errorf("claims inesperados: %+v", c)
	}
	if !c.TechniqueAllowed("trace_c2_origin") || c.TechniqueAllowed("active_countermeasure") {
		t.Error("TechniqueAllowed incorreto")
	}
}

func TestIssueFailsClosedWithoutKey(t *testing.T) {
	if _, err := Issue(nil, validClaims(time.Now().UnixMilli())); err == nil {
		t.Error("Issue sem chave privada devia falhar (fail-closed)")
	}
	if _, err := Issue(ed25519.PrivateKey{1, 2, 3}, validClaims(time.Now().UnixMilli())); err == nil {
		t.Error("Issue com chave curta devia falhar")
	}
}

func TestVerifyRejectsWrongKeyAndTamper(t *testing.T) {
	pub, priv := testKeys(t)
	tok := issue(t, priv, validClaims(time.Now().UnixMilli()))
	otherPub, _ := testKeys(t)
	if _, err := Verify(otherPub, tok, "tenant-01", time.Now()); err == nil {
		t.Error("chave pública errada aceitou a assinatura")
	}
	parts := strings.Split(tok, ".")
	forged := parts[0] + "." + strings.Repeat("A", len(parts[1]))
	if _, err := Verify(pub, forged, "tenant-01", time.Now()); err == nil {
		t.Error("assinatura adulterada aceite")
	}
	for _, bad := range []string{"", "lixo", tok + ".extra"} {
		if _, err := Verify(pub, bad, "tenant-01", time.Now()); err == nil {
			t.Errorf("token malformado %q aceite", bad)
		}
	}
}

func TestVerifyWindowAndTenant(t *testing.T) {
	pub, priv := testKeys(t)
	now := time.Now()
	base := validClaims(now.UnixMilli())

	c := base
	c.NotBeforeMs = now.UnixMilli() + 60_000
	if _, err := Verify(pub, issue(t, priv, c), "tenant-01", now); err == nil {
		t.Error("token antes de not_before aceite")
	}
	c = base
	c.ExpiresAtMs = now.UnixMilli() - 1
	if _, err := Verify(pub, issue(t, priv, c), "tenant-01", now); err == nil {
		t.Error("token expirado aceite")
	}
	if _, err := Verify(pub, issue(t, priv, base), "tenant-02", now); err == nil {
		t.Error("token de outro tenant aceite")
	}
	c = base
	c.ScopeAllowlist = nil
	if _, err := Verify(pub, issue(t, priv, c), "tenant-01", now); err == nil {
		t.Error("scope vazio aceite")
	}
	c = base
	c.CaseID = ""
	if _, err := Verify(pub, issue(t, priv, c), "tenant-01", now); err == nil {
		t.Error("case_id vazio aceite")
	}
}

func TestInScope(t *testing.T) {
	scope := []string{"198.51.100.0/24", "dc01.simlab.local", "10.0.0.7"}
	cases := []struct {
		target string
		want   bool
	}{
		{"198.51.100.42", true},
		{"198.51.100.255", true},
		{"198.51.101.1", false},
		{"DC01.SIMLAB.LOCAL", true}, // host: case-insensitive
		{"dc02.simlab.local", false},
		{"10.0.0.7", true},
		{"10.0.0.8", false},
		{"", false},
		{"192.168.1.1", false},
	}
	for _, tc := range cases {
		if got := InScope(scope, tc.target); got != tc.want {
			t.Errorf("InScope(%q)=%v, quer %v", tc.target, got, tc.want)
		}
	}
	if InScope(nil, "10.0.0.7") {
		t.Error("allowlist vazia nunca deve aceitar")
	}
	if InScope([]string{""}, "10.0.0.7") {
		t.Error("entrada vazia nunca deve aceitar")
	}
}

func TestValidateScopeEntry(t *testing.T) {
	for _, ok := range []string{"10.0.0.1", "198.51.100.0/24", "2001:db8::1", "2001:db8::/32", " 10.0.0.9 "} {
		if !ValidateScopeEntry(ok) {
			t.Errorf("%q devia ser válido", ok)
		}
	}
	for _, bad := range []string{"", " ", "dc01.local", "10.0.0.0/33", "999.1.1.1", "10.0.0.1/24/8", "*"} {
		if ValidateScopeEntry(bad) {
			t.Errorf("%q devia ser inválido", bad)
		}
	}
}

func TestCoreTokenFormatAndSignature(t *testing.T) {
	key := []byte("chave-hmac-teste")
	exp := int64(1796823333005)
	tok, err := CoreToken(key, "case-42", "trace_c2_origin", "198.51.100.42", exp)
	if err != nil {
		t.Fatalf("CoreToken: %v", err)
	}
	// Formato exato validado por legal_token_case no Core (action.rs).
	wantPrefix := "case:case-42|action:trace_c2_origin|target:198.51.100.42|exp:1796823333005|sig:hmac256:"
	if !strings.HasPrefix(tok, wantPrefix) {
		t.Errorf("formato inesperado:\n got=%q\nwant prefix=%q", tok, wantPrefix)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("legal|case-42|trace_c2_origin|198.51.100.42|1796823333005"))
	wantSig := "hmac256:" + hex.EncodeToString(mac.Sum(nil))
	if !strings.HasSuffix(tok, wantSig) {
		t.Errorf("assinatura incorreta: got=%q want suffix=%q", tok, wantSig)
	}
	// Determinístico e sensível à chave.
	tok2, _ := CoreToken(key, "case-42", "trace_c2_origin", "198.51.100.42", exp)
	if tok != tok2 {
		t.Error("CoreToken não determinístico")
	}
	tok3, _ := CoreToken([]byte("outra-chave"), "case-42", "trace_c2_origin", "198.51.100.42", exp)
	if tok == tok3 {
		t.Error("chave diferente produziu a mesma assinatura")
	}
	if _, err := CoreToken(nil, "c", "a", "t", exp); err == nil {
		t.Error("sem chave devia falhar (fail-closed)")
	}
}

func TestRequiresLegalGate(t *testing.T) {
	for _, a := range []string{"fingerprint_attacker_infra", "trace_c2_origin", "active_countermeasure", " trace_c2_origin "} {
		if !RequiresLegalGate(a) {
			t.Errorf("%q devia exigir gate legal", a)
		}
	}
	for _, a := range []string{"block_ip", "block_host", "isolate_endpoint", "kill_and_quarantine", "capture_forensic_snapshot", ""} {
		if RequiresLegalGate(a) {
			t.Errorf("%q NÃO devia exigir gate legal", a)
		}
	}
}
