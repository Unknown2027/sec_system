package policy

import "testing"

func boolP(b bool) *bool        { return &b }
func floatP(f float64) *float64 { return &f }
func intP(i int) *int           { return &i }

func TestMatchesConditions(t *testing.T) {
	f := Facts{ClientID: "t", Target: "host", CanaryTouch: true, MLScore: 0.9, Severity: 3, Kind: "canary_hit"}
	cases := []struct {
		name string
		rule Rule
		want bool
	}{
		{"sem condicoes", Rule{ID: "r", Enabled: true}, true},
		{"desativada", Rule{ID: "r", Enabled: false}, false},
		{"canary ok", Rule{ID: "r", Enabled: true, CanaryTouch: boolP(true)}, true},
		{"canary mismatch", Rule{ID: "r", Enabled: true, CanaryTouch: boolP(false)}, false},
		{"ml acima", Rule{ID: "r", Enabled: true, MLScoreGT: floatP(0.85)}, true},
		{"ml igual (GT estrito)", Rule{ID: "r", Enabled: true, MLScoreGT: floatP(0.9)}, false},
		{"ml abaixo", Rule{ID: "r", Enabled: true, MLScoreGT: floatP(0.95)}, false},
		{"sev suficiente", Rule{ID: "r", Enabled: true, MinSeverity: intP(3)}, true},
		{"sev insuficiente", Rule{ID: "r", Enabled: true, MinSeverity: intP(4)}, false},
		{"todas juntas", Rule{ID: "r", Enabled: true, CanaryTouch: boolP(true), MLScoreGT: floatP(0.5), MinSeverity: intP(1)}, true},
	}
	for _, tc := range cases {
		if got := tc.rule.Matches(f); got != tc.want {
			t.Errorf("%s: Matches=%v, quer %v", tc.name, got, tc.want)
		}
	}
}

func TestEvaluateFirstMatchWins(t *testing.T) {
	f := Facts{CanaryTouch: true, MLScore: 0.99}
	rules := []Rule{
		{ID: "primeira", Enabled: true, Actions: []string{"capture_forensic_snapshot"}},
		{ID: "segunda", Enabled: true, Actions: []string{"block_ip"}},
	}
	plan := Evaluate(rules, f, "dry_run", false)
	if plan.MatchedRuleID != "primeira" || len(plan.Actions) != 1 || plan.Actions[0] != "capture_forensic_snapshot" {
		t.Errorf("plano inesperado: %+v", plan)
	}
	if plan.ObserveOnly {
		t.Error("dry_run não devia ser ObserveOnly")
	}
}

func TestEvaluateObserveStripsActions(t *testing.T) {
	f := Facts{CanaryTouch: true}
	rules := []Rule{{ID: "r", Enabled: true, Actions: []string{"block_ip", "isolate_endpoint"}}}
	for _, lvl := range []string{"observe", ""} {
		plan := Evaluate(rules, f, lvl, false)
		if !plan.ObserveOnly || len(plan.Actions) != 0 {
			t.Errorf("lvl=%q: %+v (quer ObserveOnly sem ações)", lvl, plan)
		}
		if plan.MatchedRuleID != "r" {
			t.Errorf("lvl=%q: regra devia casar e ser registada: %+v", lvl, plan)
		}
	}
}

func TestEvaluateProtectedAssetSkipped(t *testing.T) {
	f := Facts{CanaryTouch: true}
	rules := []Rule{{
		ID: "r", Enabled: true, SkipIfProtected: true,
		Actions: []string{"block_ip", "activate_tarpit", "isolate_endpoint"},
	}}
	plan := Evaluate(rules, f, "dry_run", true)
	if len(plan.Actions) != 1 || plan.Actions[0] != "activate_tarpit" {
		t.Errorf("ações inesperadas (protegido): %v", plan.Actions)
	}
	wantBlocked := map[string]bool{"block_ip": true, "isolate_endpoint": true}
	if len(plan.BlockedProtected) != 2 {
		t.Fatalf("BlockedProtected=%v, quer 2 entradas", plan.BlockedProtected)
	}
	for _, b := range plan.BlockedProtected {
		if !wantBlocked[b] {
			t.Errorf("blocked inesperado: %q", b)
		}
	}
	// Sem SkipIfProtected: regra não filtra (responsabilidade do handler/Core).
	rules[0].SkipIfProtected = false
	plan = Evaluate(rules, f, "dry_run", true)
	if len(plan.Actions) != 3 || len(plan.BlockedProtected) != 0 {
		t.Errorf("sem skip devia manter tudo: %+v", plan)
	}
}

func TestEvaluateNoMatchAndTTL(t *testing.T) {
	f := Facts{MLScore: 0.1}
	rules := []Rule{
		{ID: "off", Enabled: false, Actions: []string{"block_ip"}},
		{ID: "nomatch", Enabled: true, MLScoreGT: floatP(0.9), Actions: []string{"block_ip"}},
	}
	plan := Evaluate(rules, f, "auto_contain", false)
	if plan.MatchedRuleID != "" || len(plan.Actions) != 0 || plan.ObserveOnly {
		t.Errorf("sem match: %+v", plan)
	}
	r2 := Rule{ID: "ttl", Enabled: true, TTLSeconds: 600, Actions: []string{"capture_forensic_snapshot"}}
	plan = Evaluate([]Rule{r2}, Facts{}, "dry_run", false)
	if plan.MatchedRuleID != "ttl" || plan.TTLSeconds != 600 {
		t.Errorf("TTL/regra: %+v", plan)
	}
}

func TestDefaultRuleAndProtectionSensitive(t *testing.T) {
	d := DefaultRule()
	if !d.Enabled || d.CanaryTouch == nil || !*d.CanaryTouch || d.MLScoreGT == nil || *d.MLScoreGT != 0.85 || !d.SkipIfProtected {
		t.Errorf("DefaultRule inesperada: %+v", d)
	}
	if !d.Matches(Facts{CanaryTouch: true, MLScore: 0.9}) {
		t.Error("DefaultRule devia casar com canary+ml alto")
	}
	if d.Matches(Facts{CanaryTouch: true, MLScore: 0.85}) {
		t.Error("DefaultRule não devia casar no limiar exato (GT estrito)")
	}
	for _, a := range []string{"block_ip", "block_host", "isolate_endpoint", "kill_and_quarantine"} {
		if !ProtectionSensitive[a] {
			t.Errorf("%q devia ser sensível a proteção", a)
		}
	}
	for _, a := range []string{"capture_forensic_snapshot", "activate_tarpit", "trace_c2_origin", ""} {
		if ProtectionSensitive[a] {
			t.Errorf("%q NÃO devia ser sensível a proteção", a)
		}
	}
}
