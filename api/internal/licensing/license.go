// Package licensing implementa o modelo comercial multi-tenant do FCF
// (Prompt 12): planos, quotas, módulos vendáveis e licenças assinadas
// Ed25519 verificáveis offline (deploy On-Premise sem phone-home).
//
// Falha fechado: sem chave pública configurada a verificação rejeita;
// sem chave privada a emissão rejeita. Nenhum segredo é hardcoded —
// as chaves vêm de FCF_LICENSE_ED25519_SEED / FCF_LICENSE_PUBLIC_KEY_HEX.
package licensing

import (
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
)

// Módulos vendáveis (SKU). "core_defense" é a base em todos os planos.
const (
	ModuleCoreDefense  = "core_defense"
	ModuleDeception    = "deception"
	ModuleMLScoring    = "ml_scoring"
	ModuleForensicsPro = "forensics_pro"
)

// Edições do produto (separação jurídica da Camada 3 — Prompt 12 req. 3).
const (
	EditionStandardB2B       = "standard_b2b"
	EditionEnterpriseDefense = "enterprise_defense"
	EditionAuthorizedGov     = "authorized_gov"
)

// ValidEditions: normalizadas (trim + lowercase) aceites no onboarding.
var ValidEditions = map[string]bool{
	EditionStandardB2B:       true,
	EditionEnterpriseDefense: true,
	EditionAuthorizedGov:     true,
}

// NormalizeEdition devolve a edição canónica ou "" se inválida.
// "" mapeia para standard_b2b (edição comercial por omissão, fail-safe).
func NormalizeEdition(s string) string {
	e := strings.ToLower(strings.TrimSpace(s))
	if e == "" {
		return EditionStandardB2B
	}
	if ValidEditions[e] {
		return e
	}
	return ""
}

// Plan é o plano comercial de um tenant: quotas + módulos habilitados.
type Plan struct {
	ClientID               string   `json:"client_id"`
	Code                   string   `json:"plan_code"` // standard|pro|enterprise|custom
	MaxActiveAgents        int      `json:"max_active_agents"`
	AuditRetentionDays     int      `json:"audit_retention_days"`
	ForensicsRetentionDays int      `json:"forensics_retention_days"`
	Modules                []string `json:"modules"`
	ExpiresAtMs            int64    `json:"expires_at_ms,omitempty"` // 0 = sem expiração registada
	LicenseToken           string   `json:"license_token,omitempty"`
	UpdatedAtMs            int64    `json:"updated_at_ms,omitempty"`
}

// HasModule indica se o módulo está habilitado neste plano.
func (p Plan) HasModule(m string) bool {
	for _, x := range p.Modules {
		if x == m {
			return true
		}
	}
	return false
}

// Expired: licença com expiração no passado (0 = nunca expira no plano).
func (p *Plan) Expired(now time.Time) bool {
	return p != nil && p.ExpiresAtMs > 0 && now.UnixMilli() > p.ExpiresAtMs
}

// Catalog devolve os planos de prateleira (ponto de partida do onboarding).
func Catalog() map[string]Plan {
	return map[string]Plan{
		"standard": {
			Code: "standard", MaxActiveAgents: 25,
			AuditRetentionDays: 365, ForensicsRetentionDays: 90,
			Modules: []string{ModuleCoreDefense},
		},
		"pro": {
			Code: "pro", MaxActiveAgents: 100,
			AuditRetentionDays: 730, ForensicsRetentionDays: 180,
			Modules: []string{ModuleCoreDefense, ModuleDeception, ModuleMLScoring},
		},
		"enterprise": {
			Code: "enterprise", MaxActiveAgents: 1000,
			AuditRetentionDays: 2555, ForensicsRetentionDays: 365,
			Modules: []string{ModuleCoreDefense, ModuleDeception, ModuleMLScoring, ModuleForensicsPro},
		},
	}
}

// DefaultPlan: plano standard para um tenant novo (sem módulos opt-in).
func DefaultPlan(clientID string) Plan {
	p := Catalog()["standard"]
	p.ClientID = clientID
	return p
}

// Claims é o payload assinado da licença offline (Ed25519, formato
// compacto de auth.SignEd25519). Verificável sem rede pelo cliente.
type Claims struct {
	LicenseID     string   `json:"license_id"`
	ClientID      string   `json:"client_id"`
	PlanCode      string   `json:"plan_code"`
	Modules       []string `json:"modules"`
	MaxAgents     int      `json:"max_active_agents"`
	AuditDays     int      `json:"audit_retention_days"`
	ForensicsDays int      `json:"forensics_retention_days"`
	Edition       string   `json:"edition"`
	IssuedAtMs    int64    `json:"issued_at_ms"`
	ExpiresAtMs   int64    `json:"expires_at_ms"`
	Issuer        string   `json:"issuer"`
}

// ToPlan converte claims verificadas num plano aplicável ao tenant.
func (c Claims) ToPlan() Plan {
	return Plan{
		ClientID: c.ClientID, Code: c.PlanCode,
		MaxActiveAgents:    c.MaxAgents,
		AuditRetentionDays: c.AuditDays, ForensicsRetentionDays: c.ForensicsDays,
		Modules: c.Modules, ExpiresAtMs: c.ExpiresAtMs,
	}
}

// Issue assina um payload de licença com a chave privada do fornecedor.
// Fail-closed sem chave (nunca emite licença "dev").
func Issue(priv ed25519.PrivateKey, c Claims) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", fmt.Errorf("licensing: chave privada Ed25519 ausente (fail-closed)")
	}
	if strings.TrimSpace(c.ClientID) == "" {
		return "", fmt.Errorf("licensing: client_id obrigatório")
	}
	if c.Issuer == "" {
		c.Issuer = "fcf"
	}
	c.Edition = NormalizeEdition(c.Edition)
	if c.Edition == "" {
		return "", fmt.Errorf("licensing: edition inválida %q", c.Edition)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", fmt.Errorf("licensing: serializar claims: %w", err)
	}
	return auth.SignEd25519(priv, raw), nil
}

// Verify valida assinatura Ed25519, tenant esperado e janela temporal.
// Sem chave pública (tamanho errado) rejeita sempre — fail-closed.
func Verify(pub ed25519.PublicKey, token, wantClientID string, now time.Time) (Claims, error) {
	raw, ok := auth.VerifyEd25519(pub, token)
	if !ok {
		return Claims{}, fmt.Errorf("licensing: assinatura Ed25519 inválida")
	}
	var c Claims
	if err := json.Unmarshal(raw, &c); err != nil {
		return Claims{}, fmt.Errorf("licensing: payload inválido: %w", err)
	}
	if wantClientID != "" && c.ClientID != wantClientID {
		return Claims{}, fmt.Errorf("licensing: licença emitida para outro tenant (%q != %q)", c.ClientID, wantClientID)
	}
	if c.ExpiresAtMs > 0 && now.UnixMilli() > c.ExpiresAtMs {
		return Claims{}, fmt.Errorf("licensing: licença expirada")
	}
	if c.IssuedAtMs > 0 && now.UnixMilli() < c.IssuedAtMs {
		return Claims{}, fmt.Errorf("licensing: licença ainda não vigente")
	}
	return c, nil
}

// EditionAllowsHackBack: só enterprise_defense/authorized_gov expõem a
// Camada 3. A edição comercial padrão B2B recusa sempre, mesmo com token
// legal válido (defesa em profundidade — o Core volta a verificar).
func EditionAllowsHackBack(edition string) bool {
	switch NormalizeEdition(edition) {
	case EditionEnterpriseDefense, EditionAuthorizedGov:
		return true
	}
	return false
}
