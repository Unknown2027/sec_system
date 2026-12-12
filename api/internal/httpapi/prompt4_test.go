package httpapi

import (
	"context"
	"strings"
	"testing"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/store"
)

// seedIncidents: 2 incidentes em tenant-a (1 CRITICAL canary, 1 INFO) e 1 em tenant-b.
func seedIncidents(t *testing.T, e *env) {
	t.Helper()
	ctx := context.Background()
	mk := func(inc *store.Incident) {
		if _, err := e.srv.Store().PutIncident(ctx, inc); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}
	mk(&store.Incident{ID: "inc-crit", ClientID: "tenant-a", Title: "Cadeia em WS-1042",
		Severity: 2, AttackStage: "canary_hit", Stages: []string{"recon", "canary_hit"},
		TTPs: []string{"T1110"}, MLScore: 0.93, Rationale: "canary tocado com score alto",
		MatchedRuleID: "canary-high-ml", Approved: true, Host: "WS-1042",
		EventIDs: []string{"e1", "e2"}, DecisionIDs: []string{"d2"}, DecisionID: "d2",
		FirstSeenMs: 1000, LastSeenMs: 3000})
	mk(&store.Incident{ID: "inc-info", ClientID: "tenant-a", Title: "Ruído",
		Severity: 0, AttackStage: "recon", MLScore: 0.1, Host: "WS-09",
		EventIDs: []string{"e9"}, FirstSeenMs: 500, LastSeenMs: 600})
	mk(&store.Incident{ID: "inc-crit", ClientID: "tenant-b", Title: "Segredo B",
		Severity: 2, Host: "WS-B", MLScore: 0.5, FirstSeenMs: 10, LastSeenMs: 20})
}

func TestPrompt4IncidentsListAndDetail(t *testing.T) {
	e := newEnv(t)
	seedIncidents(t, e)
	_ = e.srv.Store().SetPosture(context.Background(), "tenant-a", "dry_run")
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, false)

	code, out := e.do(t, "GET", "/api/v1/incidents", soc, nil)
	if code != 200 {
		t.Fatalf("list: %d %v", code, out)
	}
	incs, _ := out["incidents"].([]any)
	if len(incs) != 2 || out["total"].(float64) != 2 {
		t.Fatalf("esperados 2 incidentes do tenant-a: %+v", out)
	}
	first := incs[0].(map[string]any)
	if first["id"] != "inc-crit" || first["severity_label"] != "CRITICAL" ||
		first["rationale"] != "canary tocado com score alto" || first["ml_score"].(float64) != 0.93 {
		t.Fatalf("primeiro incidente errado: %+v", first)
	}

	// Filtros: severidade, estágio, status, janela temporal, paginação.
	code, out = e.do(t, "GET", "/api/v1/incidents?severity=2", soc, nil)
	if code != 200 || len(out["incidents"].([]any)) != 1 {
		t.Fatalf("filtro severidade: %d %+v", code, out)
	}
	code, out = e.do(t, "GET", "/api/v1/incidents?stage=canary_hit", soc, nil)
	if code != 200 || len(out["incidents"].([]any)) != 1 {
		t.Fatalf("filtro estagio: %d %+v", code, out)
	}
	code, out = e.do(t, "GET", "/api/v1/incidents?status=resolved", soc, nil)
	if code != 200 || len(out["incidents"].([]any)) != 0 {
		t.Fatalf("filtro status: %d %+v", code, out)
	}
	code, out = e.do(t, "GET", "/api/v1/incidents?since=2000&until=4000", soc, nil)
	if code != 200 || len(out["incidents"].([]any)) != 1 {
		t.Fatalf("filtro janela: %d %+v", code, out)
	}
	code, out = e.do(t, "GET", "/api/v1/incidents?limit=1&offset=1", soc, nil)
	if code != 200 || len(out["incidents"].([]any)) != 1 || out["total"].(float64) != 2 {
		t.Fatalf("paginacao: %d %+v", code, out)
	}
	code, _ = e.do(t, "GET", "/api/v1/incidents?status=inexistente", soc, nil)
	if code != 400 {
		t.Fatalf("status invalido deve ser 400: %d", code)
	}

	// Detalhe: eventos + plano sugerido pelo Policy Engine.
	code, out = e.do(t, "GET", "/api/v1/incidents/inc-crit", soc, nil)
	if code != 200 {
		t.Fatalf("detalhe: %d %v", code, out)
	}
	plan, _ := out["policy_plan"].(map[string]any)
	if plan == nil || plan["matched_rule_id"] != "canary-high-ml" {
		t.Fatalf("plano sugerido errado: %+v", out["policy_plan"])
	}
	if len(out["events"].([]any)) != 2 {
		t.Fatalf("eventos correlacionados errados: %+v", out["events"])
	}
}

func auditHas(t *testing.T, e *env, tenant, action, substr string) {
	t.Helper()
	entries, err := e.srv.Store().AuditLog(context.Background(), tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, en := range entries {
		if en.Action == action && (substr == "" || strings.Contains(en.Detail, substr)) {
			return
		}
	}
	t.Fatalf("audit_log do %s sem %s/%q", tenant, action, substr)
}
