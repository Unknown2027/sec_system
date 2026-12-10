// Package auth implementa autenticacao (JWT HS256 + verificacao Ed25519),
// RBAC e a identidade do chamador. Zero segredos hardcoded: todas as chaves
// vem do ambiente (FCF_JWT_SECRET, FCF_LEGAL_ED25519_SEED) e a ausencia de
// configuracao falha fechado (verificacao sempre rejeita).
package auth

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Role e o papel RBAC de um utilizador (Passo 6).
type Role string

const (
	RoleViewer               Role = "viewer"
	RoleSOCAnalyst           Role = "soc_analyst"
	RoleIncidentResponder    Role = "incident_responder"
	RoleForensicInvestigator Role = "forensic_investigator"
	RoleLegalApprover        Role = "legal_approver"
	RoleAdmin                Role = "admin"
)

func (r Role) Valid() bool {
	switch r {
	case RoleViewer, RoleSOCAnalyst, RoleIncidentResponder, RoleForensicInvestigator, RoleLegalApprover, RoleAdmin:
		return true
	}
	return false
}

// Claims do JWT de acesso.
type Claims struct {
	Subject   string `json:"sub"`
	ClientID  string `json:"client_id"`
	Role      Role   `json:"role"`
	MFA       bool   `json:"mfa"`
	ExpiresAt int64  `json:"exp"`
	IssuedAt  int64  `json:"iat"`
	Issuer    string `json:"iss,omitempty"`
}

// Identity e a identidade autenticada derivada das claims.
type Identity struct {
	Subject  string
	ClientID string
	Role     Role
	MFA      bool
}

var (
	ErrMissingSecret   = errors.New("auth: FCF_JWT_SECRET nao configurado (fail-closed)")
	ErrInvalidToken    = errors.New("auth: token invalido")
	ErrExpiredToken    = errors.New("auth: token expirado")
	ErrWrongAlgorithm  = errors.New("auth: algoritmo nao permitido")
	ErrMissingIdentity = errors.New("auth: identidade incompleta (sub/client_id/role)")
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func signHS256(secret []byte, signingInput string) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(signingInput))
	return mac.Sum(nil)
}

// SignToken emite um JWT HS256 (uso interno/testes; em producao os tokens
// vem do IdP OAuth2 e sao apenas verificados por ParseAndVerify).
func SignToken(secret []byte, c Claims) (string, error) {
	if len(secret) == 0 {
		return "", ErrMissingSecret
	}
	if c.Issuer == "" {
		c.Issuer = "fcf-controlplane"
	}
	now := time.Now().Unix()
	if c.IssuedAt == 0 {
		c.IssuedAt = now
	}
	if c.ExpiresAt == 0 {
		c.ExpiresAt = now + 3600
	}
	h, _ := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	p, _ := json.Marshal(c)
	input := b64url(h) + "." + b64url(p)
	return input + "." + b64url(signHS256(secret, input)), nil
}

// ParseAndVerify valida assinatura HS256 (tempo constante), exp e claims.
func ParseAndVerify(secret []byte, token string) (Identity, error) {
	if len(secret) == 0 {
		return Identity{}, ErrMissingSecret
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Identity{}, ErrInvalidToken
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	var h jwtHeader
	if json.Unmarshal(headerRaw, &h) != nil || h.Alg != "HS256" {
		return Identity{}, ErrWrongAlgorithm
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	expected := signHS256(secret, parts[0]+"."+parts[1])
	if subtle.ConstantTimeCompare(sig, expected) != 1 {
		return Identity{}, ErrInvalidToken
	}
	payloadRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Identity{}, ErrInvalidToken
	}
	var c Claims
	if json.Unmarshal(payloadRaw, &c) != nil {
		return Identity{}, ErrInvalidToken
	}
	if c.ExpiresAt > 0 && time.Now().Unix() > c.ExpiresAt {
		return Identity{}, ErrExpiredToken
	}
	if strings.TrimSpace(c.Subject) == "" || strings.TrimSpace(c.ClientID) == "" || !c.Role.Valid() {
		return Identity{}, ErrMissingIdentity
	}
	return Identity{Subject: c.Subject, ClientID: strings.TrimSpace(c.ClientID), Role: c.Role, MFA: c.MFA}, nil
}

// ---- Tokens legais Ed25519 (JWT assinado, ver internal/legal) ------------

// SignEd25519 assina payload (formato compacto: base64url(payload).base64url(sig)).
func SignEd25519(priv ed25519.PrivateKey, payload []byte) string {
	sig := ed25519.Sign(priv, payload)
	return b64url(payload) + "." + b64url(sig)
}

// VerifyEd25519 verifica um token SignEd25519 contra a chave publica.
func VerifyEd25519(pub ed25519.PublicKey, token string) (payload []byte, ok bool) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(sig) != ed25519.SignatureSize {
		return nil, false
	}
	if !ed25519.Verify(pub, raw, sig) {
		return nil, false
	}
	return raw, true
}

// PublicKeyFromSeed deriva o par de chaves de um seed hex (32 bytes) do
// ambiente. Seed vazio/invalido => erro (nunca inventa chave).
func PublicKeyFromSeed(seedHex string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	seedHex = strings.TrimSpace(seedHex)
	if seedHex == "" {
		return nil, nil, fmt.Errorf("auth: seed Ed25519 vazio")
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("auth: seed Ed25519 invalido (esperado %d bytes hex)", ed25519.SeedSize)
	}
	priv := ed25519.NewKeyFromSeed(seed)
	return priv.Public().(ed25519.PublicKey), priv, nil
}

// HasRole indica se a identidade tem exatamente o papel pedido
// (sem hierarquia implicita: admin nao herda os restantes papeis).
func (id Identity) HasRole(need Role) bool { return id.Role == need }

// RequireRole devolve erro quando o papel nao coincide (403 no handler).
func (id Identity) RequireRole(need Role) error {
	if id.Role != need {
		return fmt.Errorf("auth: papel %q nao autorizado (requer %q)", id.Role, need)
	}
	return nil
}
