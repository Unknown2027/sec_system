// threatintel — enriquecimento de indicadores com Threat Intelligence.
//
// **Exclusivamente fontes externas em allowlist** configurável
// (FCF_THREAT_INTEL_ALLOWLIST, hosts separados por vírgula). Qualquer fonte
// fora da allowlist é rejeitada SEM consulta de rede. Lookup é injetável:
// em produção chama-se um cliente HTTP restrito aos hosts permitidos; nos
// testes usa-se um stub em memória (zero rede).
package main

import (
	"strings"
	"sync"
)

// TIContext é o contexto de reputação devolvido para um indicador.
type TIContext struct {
	Indicator    string   `json:"indicator"`
	Source       string   `json:"source"`
	Reputation   string   `json:"reputation,omitempty"` // malicious|suspicious|benign|unknown
	Score        float64  `json:"score,omitempty"`      // 0..1 normalizado (Prompt 7)
	Tags         []string `json:"tags,omitempty"`       // tags do provedor/feed
	ASN          string   `json:"asn,omitempty"`
	BGPPrefix    string   `json:"bgp_prefix,omitempty"`
	Geo          string   `json:"geo,omitempty"`
	AbuseContact string   `json:"abuse_contact,omitempty"`
	FirstSeen    string   `json:"first_seen,omitempty"`
}

// TILookup consulta uma fonte TI permitida. Devolve erro se a fonte não
// estiver na allowlist (fail-closed, antes de qualquer I/O).
type TILookup func(indicator, source string) (TIContext, error)

// ThreatIntelEngine valida fontes contra a allowlist e consulta o lookup.
type ThreatIntelEngine struct {
	mu        sync.RWMutex
	allowlist map[string]bool
	lookup    TILookup
}

// NewThreatIntelEngine cria o engine com a allowlist de hosts permitidos.
func NewThreatIntelEngine(allowlist []string, lookup TILookup) *ThreatIntelEngine {
	m := make(map[string]bool, len(allowlist))
	for _, h := range allowlist {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			m[h] = true
		}
	}
	return &ThreatIntelEngine{allowlist: m, lookup: lookup}
}

// DefaultThreatIntelEngine usa FCF_THREAT_INTEL_ALLOWLIST + clientes HTTP
// reais (Prompt 7) para provedores conhecidos. Hosts fora da allowlist
// NUNCA são consultados (fail-closed); APIs sem chave configurada devolvem
// erro tratado como "sem contexto" pelo Enrich (nunca trava o pipeline).
func DefaultThreatIntelEngine() *ThreatIntelEngine {
	return NewThreatIntelEngine(ThreatIntelAllowlist(), DefaultTILookup())
}

// IsAllowedSource confirma se o host está na allowlist.
func (e *ThreatIntelEngine) IsAllowedSource(source string) bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.allowlist[strings.ToLower(strings.TrimSpace(source))]
}

// Enrich consulta TODAS as fontes pedidas, apenas as permitidas; as restantes
// são silenciosamente ignoradas (nunca consultadas). Devolve os contextos.
func (e *ThreatIntelEngine) Enrich(indicator string, sources []string) []TIContext {
	if indicator == "" || e.lookup == nil {
		return nil
	}
	var out []TIContext
	for _, src := range sources {
		if !e.IsAllowedSource(src) {
			continue // fora da allowlist ⇒ nunca se consulta
		}
		if ctx, err := e.lookup(indicator, src); err == nil {
			out = append(out, ctx)
		}
	}
	return out
}

// IndicatorsOf extrai indicadores (IP/domínio/hash) de um evento/incidente.
func IndicatorsOf(e Event) []string {
	var out []string
	for _, v := range []string{e.SrcIP, e.DstIP} {
		if v != "" {
			out = append(out, v)
		}
	}
	if e.CanaryID != "" {
		out = append(out, e.CanaryID)
	}
	if e.EvidenceHashSha256 != "" {
		out = append(out, e.EvidenceHashSha256)
	}
	return dedupeStrings(out)
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
