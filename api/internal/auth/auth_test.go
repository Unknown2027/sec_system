package auth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var testSecret = []byte("segredo-de-teste-unitario")

func mustToken(t *testing.T, c Claims) string {
	t.Helper()
	tok, err := SignToken(testSecret, c)
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}
	return tok
}

func validClaims(role Role) Claims {
	now := time.Now().Unix()
	return Claims{Subject: "alice", ClientID: "tenant-01", Role: role, MFA: true, IssuedAt: now, ExpiresAt: now + 600}
}

func TestSignAndVerifyRoundTrip(t *testing.T) {
	id, err := ParseAndVerify(testSecret, mustToken(t, validClaims(RoleAdmin)))
	if err != nil {
		t.Fatalf("ParseAndVerify: %v", err)
	}
	if id.Subject != "alice" || id.ClientID != "tenant-01" || id.Role != RoleAdmin || !id.MFA {
		t.Errorf("identidade inesperada: %+v", id)
	}
}

func TestMissingSecretFailsClosed(t *testing.T) {
	if _, err := SignToken(nil, validClaims(RoleAdmin)); !errors.Is(err, ErrMissingSecret) {
		t.Errorf("SignToken sem secret: err=%v, quer %v", err, ErrMissingSecret)
	}
	tok := mustToken(t, validClaims(RoleAdmin))
	if _, err := ParseAndVerify(nil, tok); !errors.Is(err, ErrMissingSecret) {
		t.Errorf("ParseAndVerify sem secret: err=%v, quer %v", err, ErrMissingSecret)
	}
}

func TestRejectsWrongSecretAndTamperedPayload(t *testing.T) {
	tok := mustToken(t, validClaims(RoleAdmin))
	if _, err := ParseAndVerify([]byte("outro-segredo"), tok); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("segredo errado: err=%v, quer %v", err, ErrInvalidToken)
	}
	parts := strings.Split(tok, ".")
	c := validClaims(RoleViewer)
	c.Role = RoleAdmin
	p, _ := json.Marshal(c)
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString(p) + "." + parts[2]
	if _, err := ParseAndVerify(testSecret, tampered); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("payload adulterado: err=%v, quer %v", err, ErrInvalidToken)
	}
}

func TestRejectsNonHS256Algorithm(t *testing.T) {
	good := mustToken(t, validClaims(RoleViewer))
	parts := strings.Split(good, ".")
	for _, alg := range []string{"none", "None", "HS384", "RS256", ""} {
		h, _ := json.Marshal(jwtHeader{Alg: alg, Typ: "JWT"})
		tok := base64.RawURLEncoding.EncodeToString(h) + "." + parts[1] + "." + parts[2]
		if _, err := ParseAndVerify(testSecret, tok); !errors.Is(err, ErrWrongAlgorithm) {
			t.Errorf("alg=%q: err=%v, quer %v", alg, err, ErrWrongAlgorithm)
		}
	}
}

func TestRejectsMalformedAndShortSignature(t *testing.T) {
	for _, tok := range []string{"", "abc", "a.b", "a.b.c.d", "..", "!!!.@@@.###"} {
		if _, err := ParseAndVerify(testSecret, tok); err == nil {
			t.Errorf("token %q aceite indevidamente", tok)
		}
	}
	parts := strings.Split(mustToken(t, validClaims(RoleViewer)), ".")
	short := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString([]byte{1, 2, 3})
	if _, err := ParseAndVerify(testSecret, short); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("assinatura curta: err=%v, quer %v", err, ErrInvalidToken)
	}
}

func TestRejectsExpiredToken(t *testing.T) {
	c := validClaims(RoleViewer)
	c.ExpiresAt = time.Now().Unix() - 10
	if _, err := ParseAndVerify(testSecret, mustToken(t, c)); !errors.Is(err, ErrExpiredToken) {
		t.Errorf("expirado: err=%v, quer %v", err, ErrExpiredToken)
	}
	c2 := validClaims(RoleViewer)
	c2.ExpiresAt = 0
	if _, err := ParseAndVerify(testSecret, mustToken(t, c2)); err != nil {
		t.Errorf("exp por defeito devia verificar: %v", err)
	}
}

func TestRejectsMissingIdentityClaims(t *testing.T) {
	exp := time.Now().Unix() + 600
	cases := []Claims{
		{ClientID: "t", Role: RoleViewer, ExpiresAt: exp},
		{Subject: "s", Role: RoleViewer, ExpiresAt: exp},
		{Subject: "s", ClientID: "t", ExpiresAt: exp},
		{Subject: "s", ClientID: "t", Role: Role("superuser"), ExpiresAt: exp},
		{Subject: " ", ClientID: "t", Role: RoleViewer, ExpiresAt: exp},
	}
	for i, c := range cases {
		if _, err := ParseAndVerify(testSecret, mustToken(t, c)); !errors.Is(err, ErrMissingIdentity) {
			t.Errorf("caso %d: err=%v, quer %v", i, err, ErrMissingIdentity)
		}
	}
}

func TestRolesExactNoHierarchy(t *testing.T) {
	admin := Identity{Role: RoleAdmin}
	if !admin.HasRole(RoleAdmin) || admin.HasRole(RoleViewer) || admin.HasRole(RoleSOCAnalyst) {
		t.Error("admin tem os papéis errados (sem hierarquia implícita)")
	}
	if err := admin.RequireRole(RoleViewer); err == nil {
		t.Error("RequireRole(viewer) para admin devia falhar (papéis exatos)")
	}
	if err := admin.RequireRole(RoleAdmin); err != nil {
		t.Errorf("RequireRole(admin): %v", err)
	}
	for _, r := range []Role{RoleViewer, RoleSOCAnalyst, RoleIncidentResponder, RoleForensicInvestigator, RoleLegalApprover, RoleAdmin} {
		if !r.Valid() {
			t.Errorf("papel %q devia ser válido", r)
		}
	}
	if Role("root").Valid() {
		t.Error("papel root não devia ser válido")
	}
}

func TestEd25519SignVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	tok := SignEd25519(priv, []byte("payload-legal"))
	raw, ok := VerifyEd25519(pub, tok)
	if !ok || string(raw) != "payload-legal" {
		t.Errorf("round-trip Ed25519 falhou: ok=%v raw=%q", ok, raw)
	}
	otherPub, _, _ := ed25519.GenerateKey(nil)
	if _, ok := VerifyEd25519(otherPub, tok); ok {
		t.Error("chave errada aceitou assinatura")
	}
	for _, bad := range []string{"", "sem-ponto", tok + ".extra", tok[:len(tok)-4]} {
		if _, ok := VerifyEd25519(pub, bad); ok {
			t.Errorf("token inválido %q aceite", bad)
		}
	}
	if _, ok := VerifyEd25519(ed25519.PublicKey{1, 2, 3}, tok); ok {
		t.Error("chave pública curta aceite")
	}
}

func TestPublicKeyFromSeed(t *testing.T) {
	seedHex := strings.Repeat("ab", 32)
	pub, priv, err := PublicKeyFromSeed(seedHex)
	if err != nil {
		t.Fatalf("seed válido: %v", err)
	}
	if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
		t.Errorf("tamanhos errados: pub=%d priv=%d", len(pub), len(priv))
	}
	pub2, _, _ := PublicKeyFromSeed(seedHex)
	if string(pub) != string(pub2) {
		t.Error("derivação não determinística")
	}
	for _, bad := range []string{"", "zz", strings.Repeat("ab", 16), strings.Repeat("ab", 33), "0x12"} {
		if _, _, err := PublicKeyFromSeed(bad); err == nil {
			t.Errorf("seed inválido %q aceite", bad)
		}
	}
}
