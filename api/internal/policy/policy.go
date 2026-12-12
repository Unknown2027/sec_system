// Package policy: Policy Engine separado do motor de deteção (Passo 6).
// Regras declarativas avaliadas sobre factos já normalizados; o engine
// nunca executa — devolve um plano (ações filtradas por ativo protegido e
// por nível de automação) que o handler despacha (ou não) ao fcf-core.
package policy

import "strings"

// Facts são os sinais de entrada de uma avaliação.
type Facts struct {
	ClientID    string  `json:"client_id"`
	Target      string  `json:"target"`
	CanaryTouch bool    `json:"canary_touch"`
	MLScore     float64 `json:"ml_score"`
	Severity    int     `json:"severity,omitempty"`
	Kind        string  `json:"kind,omitempty"`
}

// Rule é uma regra declarativa de escalada. Campos zero = "sem condição".
type Rule struct {
	ID              string   `json:"id"`
	Enabled         bool     `json:"enabled"`
	CanaryTouch     *bool    `json:"canary_touch,omitempty"`
	MLScoreGT       *float64 `json:"ml_score_gt,omitempty"`
	MinSeverity     *int     `json:"min_severity,omitempty"`
	Actions         []string `json:"actions"`
	TTLSeconds      int64    `json:"ttl_seconds,omitempty"`
	SkipIfProtected bool     `json:"skip_if_protected"` // true: nunca isolar ativo crítico
}

// Plan é o resultado de uma avaliação.
type Plan struct {
	MatchedRuleID    string   `json:"matched_rule_id,omitempty"`
	AutomationLevel  string   `json:"automation_level"`
	Actions          []string `json:"actions"`
	BlockedProtected []string `json:"blocked_protected_actions,omitempty"`
	TTLSeconds       int64    `json:"ttl_seconds,omitempty"`
	ObserveOnly      bool     `json:"observe_only"`
}

// DefaultRule é o exemplo do Passo 6: canary_touch && ml_score>0.85 ->
// capture_forensic_snapshot + activate_tarpit + isolate_endpoint.
func DefaultRule() Rule {
	ct, ms := true, 0.85
	return Rule{
		ID: "canary-high-ml", Enabled: true, CanaryTouch: &ct, MLScoreGT: &ms,
		Actions:         []string{"capture_forensic_snapshot", "activate_tarpit", "isolate_endpoint"},
		TTLSeconds:      900,
		SkipIfProtected: true,
	}
}

// actions que nunca podem atingir um ativo crítico protegido. Prompt 5
// (fecho): inclui os aliases granulares aceitar pelo Core/agente
// (block_port, isolate_interface, suspend/kill/quarantine_process) —
// mesmo conjunto que de facto atinge o host; forensic fica isento.
var ProtectionSensitive = map[string]bool{
	"block_ip": true, "block_host": true, "block_port": true,
	"isolate_endpoint": true, "isolate_interface": true,
	"kill_and_quarantine": true, "suspend_process": true,
	"kill_process": true, "quarantine_process": true,
}

func (r Rule) Matches(f Facts) bool {
	if !r.Enabled {
		return false
	}
	if r.CanaryTouch != nil && *r.CanaryTouch != f.CanaryTouch {
		return false
	}
	if r.MLScoreGT != nil && !(f.MLScore > *r.MLScoreGT) {
		return false
	}
	if r.MinSeverity != nil && f.Severity < *r.MinSeverity {
		return false
	}
	return true
}

// Evaluate devolve o plano da primeira regra que casa. Em `observe` o plano
// é apenas observacional (ObserveOnly, sem ações executáveis); ativos
// protegidos são removidos das ações sensíveis quando a regra o exige.
func Evaluate(rules []Rule, f Facts, automation string, isProtected bool) Plan {
	if automation == "" {
		automation = "observe"
	}
	plan := Plan{AutomationLevel: automation, Actions: []string{}, ObserveOnly: automation == "observe"}
	for _, r := range rules {
		if !r.Matches(f) {
			continue
		}
		plan.MatchedRuleID = r.ID
		plan.TTLSeconds = r.TTLSeconds
		for _, a := range r.Actions {
			if r.SkipIfProtected && isProtected && ProtectionSensitive[strings.TrimSpace(a)] {
				plan.BlockedProtected = append(plan.BlockedProtected, a)
				continue
			}
			plan.Actions = append(plan.Actions, a)
		}
		if plan.ObserveOnly {
			plan.Actions = []string{}
		}
		return plan
	}
	return plan
}
