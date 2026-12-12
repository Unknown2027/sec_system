package auth

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signRS256(t *testing.T, priv *rsa.PrivateKey, kid string, c map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid})
	p, _ := json.Marshal(c)
	input := b64(h) + "." + b64(p)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(sig)
}

func signEdDSA(t *testing.T, priv ed25519.PrivateKey, kid string, c map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT", "kid": kid})
	p, _ := json.Marshal(c)
	input := b64(h) + "." + b64(p)
	return input + "." + b64(ed25519.Sign(priv, []byte(input)))
}

func baseOIDCClaims() map[string]any {
	now := time.Now().Unix()
	return map[string]any{
		"sub": "alice", "client_id": "tenant-01", "role": "legal_approver", "mfa": true,
		"iss": "https://idp.example", "aud": "fcf-api", "exp": now + 600, "iat": now,
	}
}

func TestOIDCVerifyRS256AndEdDSA(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier("https://idp.example/.well-known/jwks.json", "https://idp.example", "fcf-api")
	if err != nil {
		t.Fatal(err)
	}
	v.KeysForTest(map[string]crypto.PublicKey{
		"rsa-1": &rsaKey.PublicKey,
		"ed-1":  edPriv.Public().(ed25519.PublicKey),
	})

	id, err := v.Verify(signRS256(t, rsaKey, "rsa-1", baseOIDCClaims()))
	if err != nil {
		t.Fatalf("RS256: %v", err)
	}
	if id.Subject != "alice" || id.Role != RoleLegalApprover || !id.MFA {
		t.Errorf("identidade RS256 inesperada: %+v", id)
	}
	id, err = v.Verify(signEdDSA(t, edPriv, "ed-1", baseOIDCClaims()))
	if err != nil {
		t.Fatalf("EdDSA: %v", err)
	}
	if id.Subject != "alice" {
		t.Errorf("identidade EdDSA inesperada: %+v", id)
	}

	// kid desconhecido
	if _, err := v.Verify(signRS256(t, rsaKey, "nope", baseOIDCClaims())); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("kid desconhecido: err=%v", err)
	}
	// issuer errado
	bad := baseOIDCClaims()
	bad["iss"] = "https://evil.example"
	if _, err := v.Verify(signRS256(t, rsaKey, "rsa-1", bad)); !errors.Is(err, ErrWrongIssuer) {
		t.Errorf("issuer: err=%v", err)
	}
	// expirado
	exp := baseOIDCClaims()
	exp["exp"] = time.Now().Unix() - 10
	if _, err := v.Verify(signRS256(t, rsaKey, "rsa-1", exp)); !errors.Is(err, ErrExpiredToken) {
		t.Errorf("expirado: err=%v", err)
	}
	// HS256 (mesmo com segredo partilhado) nunca é aceite pelo verificador OIDC
	hs, _ := SignToken(testSecret, ChallengesForOIDCTest())
	if _, err := v.Verify(hs); err == nil {
		t.Error("HS256 foi aceite pelo verificador OIDC/JWKS")
	}
	_ = exp
}

// ChallengesForOIDCTest monta claims HS256 equivalentes (helper de teste).
func ChallengesForOIDCTest() Claims {
	now := time.Now().Unix()
	return Claims{Subject: "alice", ClientID: "tenant-01", Role: RoleLegalApprover, MFA: true,
		Issuer: "https://idp.example", IssuedAt: now, ExpiresAt: now + 600}
}

func TestOIDCMissingFailsClosed(t *testing.T) {
	if _, err := NewVerifier("", "", ""); !errors.Is(err, ErrOIDCMissing) {
		t.Errorf("sem JWKS URL: err=%v, quer %v", err, ErrOIDCMissing)
	}
	var v *Verifier
	if _, err := v.Verify("a.b.c"); !errors.Is(err, ErrOIDCMissing) {
		t.Errorf("verifier nil: err=%v, quer %v", err, ErrOIDCMissing)
	}
}
