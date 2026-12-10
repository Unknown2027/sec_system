// Package legal: Gate Jurídico (Passo 6). Emite/valida Tokens de
// Autorização Legal Ed25519 (case_id, client_id, janela, jurisdição,
// técnicas permitidas, scope_allowlist CIDR estrito) e deriva o token
// HMAC per-ação que o fcf-core valida em core/src/action.rs
// (legal_token_case): sig = HMAC(key, "legal|<case>|<action>|<target>|<exp>")
// com o mesmo segredo do Core, FCF_DECISION_HMAC_KEY — zero segredos hardcoded.
package legal

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
)

// Claims são os campos do token legal Ed25519.
type Claims struct {
	TokenID        string   `json:"token_id"`
	CaseID         string   `json:"case_id"`
	ClientID       string   `json:"client_id"`
	Jurisdiction   string   `json:"jurisdiction"`
	Techniques     []string `json:"techniques"`
	ScopeAllowlist []string `json:"scope_allowlist"`
	NotBeforeMs    int64    `json:"not_before_ms"`
	ExpiresAtMs    int64    `json:"expires_at_ms"`
	IssuedBy       string   `json:"issued_by,omitempty"`
	ApprovalID     string   `json:"approval_id,omitempty"`
}

// CounterOffensive são as técnicas de contra-ofensiva reconhecidas pelo Core.
var CounterOffensive = map[string]bool{
	"fingerprint_attacker_infra": true,
	"trace_c2_origin":            true,
	"active_countermeasure":      true,
}

func isCounterOffensive(a string) bool { return CounterOffensive[strings.TrimSpace(a)] }

// Issue assina os claims com Ed25519 (chave do ambiente, via PublicKeyFromSeed).
func Issue(priv ed25519.PrivateKey, c Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("legal: chave privada Ed25519 ausente (fail-closed)")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return auth.SignEd25519(priv, raw), nil
}

// Verify valida assinatura, janela temporal e o tenant esperado.
func Verify(pub ed25519.PublicKey, token string, wantClientID string, now time.Time) (Claims, error) {
	raw, ok := auth.VerifyEd25519(pub, token)
	if !ok {
		return Claims{}, fmt.Errorf("legal: assinatura Ed25519 inválida")
	}
	var c Claims
	if err := json.Unmarshal(raw, &c); err != nil {
		return Claims{}, fmt.Errorf("legal: payload inválido: %w", err)
	}
	if c.CaseID == "" || c.ClientID == "" {
		return Claims{}, fmt.Errorf("legal: claims incompletos (case_id/client_id)")
	}
	if wantClientID != "" && c.ClientID != wantClientID {
		return Claims{}, fmt.Errorf("legal: client_id do token não corresponde ao tenant")
	}
	nowMs := now.UnixMilli()
	if nowMs < c.NotBeforeMs {
		return Claims{}, fmt.Errorf("legal: token ainda não válido (not_before)")
	}
	if nowMs > c.ExpiresAtMs {
		return Claims{}, fmt.Errorf("legal: token expirado")
	}
	if len(c.ScopeAllowlist) == 0 {
		return Claims{}, fmt.Errorf("legal: scope_allowlist vazia")
	}
	return c, nil
}

// TechniqueAllowed confirma que a ação é uma técnica permitida do token.
func (c Claims) TechniqueAllowed(action string) bool {
	for _, t := range c.Techniques {
		if strings.TrimSpace(t) == strings.TrimSpace(action) {
			return true
		}
	}
	return false
}

// InScope confirma alvo dentro da allowlist: igualdade exata (host/IP) ou
// IP contido num CIDR da lista. Nunca aceita lista vazia.
func InScope(scope []string, target string) bool {
	target = strings.TrimSpace(target)
	if target == "" || len(scope) == 0 {
		return false
	}
	targetIP := net.ParseIP(target)
	for _, e := range scope {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(e); err == nil {
			if targetIP != nil && cidr.Contains(targetIP) {
				return true
			}
			continue
		}
		if strings.EqualFold(e, target) {
			return true
		}
	}
	return false
}

// ValidateScopeEntry valida uma entrada da allowlist (IP ou CIDR).
func ValidateScopeEntry(e string) bool {
	e = strings.TrimSpace(e)
	if e == "" {
		return false
	}
	if _, _, err := net.ParseCIDR(e); err == nil {
		return true
	}
	return net.ParseIP(e) != nil
}

// CoreKeyFromEnv lê FCF_DECISION_HMAC_KEY (mesma chave do Core; bytes crus
// da string, como em core/src/signing.rs). Vazia ⇒ nil (fail-closed no Core).
func CoreKeyFromEnv() []byte {
	v := strings.TrimSpace(os.Getenv("FCF_DECISION_HMAC_KEY"))
	if v == "" {
		return nil
	}
	return []byte(v)
}

// CoreToken deriva o token per-ação validado por legal_token_case no Core:
// "case:<id>|action:<t>|target:<alvo>|exp:<ms>|sig:hmac256:<hex>".
func CoreToken(coreKey []byte, caseID, actionType, target string, expMs int64) (string, error) {
	if len(coreKey) == 0 {
		return "", fmt.Errorf("legal: FCF_DECISION_HMAC_KEY não configurada (fail-closed)")
	}
	msg := fmt.Sprintf("legal|%s|%s|%s|%d", strings.TrimSpace(caseID), strings.TrimSpace(actionType), strings.TrimSpace(target), expMs)
	mac := hmac.New(sha256.New, coreKey)
	mac.Write([]byte(msg))
	sig := "hmac256:" + hex.EncodeToString(mac.Sum(nil))
	return fmt.Sprintf("case:%s|action:%s|target:%s|exp:%d|sig:%s",
		strings.TrimSpace(caseID), strings.TrimSpace(actionType), strings.TrimSpace(target), expMs, sig), nil
}

// RequiresLegalGate indica ações externas/destrutivas de alto impacto:
// contra-ofensivas exigem token legal + 4 olhos antes do despacho.
func RequiresLegalGate(actionType string) bool { return isCounterOffensive(actionType) }
