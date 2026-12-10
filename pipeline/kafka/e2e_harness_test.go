// e2e_harness_test — Passo 9: harness ponta-a-ponta SEM broker Kafka.
//
// Reutiliza o código REAL do pipeline (Validate, Correlator, toProtoEvent,
// forwarder gRPC, DecisionRecordFrom) contra o fcf-core real em loopback.
// Ativo só com FCF_E2E=1 (nunca quebra `go test ./...` normal). Substitui o
// transporte Kafka pelo mesmo handler de consumer.run() linha a linha
// (decode estrito -> Validate -> forward -> decisões -> correlação ->
// handleIncident), gravando os registos `decisions` em JSONL para o
// orquestrador Python (tests/e2e) — mesmo formato que o tópico Kafka levaria.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corepb "github.com/fcf/pipeline/kafka/internal/corepb"
)

func mustJSONLine(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func appendLine(t *testing.T, path, line string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := fmt.Fprintln(f, line); err != nil {
		t.Fatal(err)
	}
}

// TestE2EHarnessCorrelacao reproduz consumer.run()+handleIncident sem broker:
// valida, encaminha cada evento ao Core e publica (em JSONL) os DecisionRecord
// de decisions/telemetry.correlated. O incidente correlacionado (kind anomaly,
// severity=2) é o que o Python usa para as ações de contenção/trace.
func TestE2EHarnessCorrelacao(t *testing.T) {
	if os.Getenv("FCF_E2E") != "1" {
		t.Skip("harness E2E (Passo 9): definir FCF_E2E=1 + FCF_E2E_EVENTS=<jsonl> + FCF_E2E_OUT=<dir>")
	}
	eventsPath := os.Getenv("FCF_E2E_EVENTS")
	outDir := os.Getenv("FCF_E2E_OUT")
	if eventsPath == "" || outDir == "" {
		t.Fatal("FCF_E2E_EVENTS e FCF_E2E_OUT obrigatórios")
	}
	endpoint := os.Getenv("FCF_CORE_ENDPOINT")
	if endpoint == "" {
		endpoint = "127.0.0.1:50051"
	}
	os.Setenv("FCF_CORE_INSECURE", "1") // loopback de teste
	fwd, err := newForwarder(endpoint)
	if err != nil {
		t.Fatalf("forwarder: %v", err)
	}
	defer fwd.close()

	if err := os.MkdirAll(outDir, 0o750); err != nil {
		t.Fatal(err)
	}
	decisionsPath := filepath.Join(outDir, "decisions.jsonl")
	correlatedPath := filepath.Join(outDir, "correlated.jsonl")
	_ = os.WriteFile(decisionsPath, nil, 0o600)
	_ = os.WriteFile(correlatedPath, nil, 0o600)

	corr := NewCorrelator(CorrelationWindow(), 3)
	raw, err := os.ReadFile(eventsPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var event Event
		dec := json.NewDecoder(strings.NewReader(line))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&event); err != nil {
			t.Fatalf("linha %d: decode estrito falhou: %v", i+1, err)
		}
		if err := Validate(event); err != nil {
			t.Fatalf("linha %d: Validate falhou: %v", i+1, err)
		}
		pb := toProtoEvent(event)
		decision, err := fwd.forward(ctx, &pb)
		if err != nil {
			t.Fatalf("linha %d: forward %s: %v", i+1, event.EventID, err)
		}
		rec := DecisionRecordFrom(event, decision)
		appendLine(t, decisionsPath, mustJSONLine(t, rec))
		if event.Attributes["forensic_ref"] != "" {
			appendLine(t, filepath.Join(outDir, "forensics.jsonl"), mustJSONLine(t, rec))
		}
		if inc := corr.Observe(event); inc != nil {
			appendLine(t, correlatedPath, mustJSONLine(t, *inc))
			pev := inc.ToEvent()
			if ref := event.Attributes["forensic_ref"]; ref != "" {
				pev.Attributes["forensic_ref"] = ref
			}
			pp := toProtoEvent(pev)
			d2, err := fwd.forward(ctx, &pp)
			if err != nil {
				t.Fatalf("cadeia %s: forward: %v", inc.IncidentID, err)
			}
			irec := DecisionRecordFrom(pev, d2)
			appendLine(t, decisionsPath, mustJSONLine(t, irec))
			if irec.ForensicRef != "" {
				appendLine(t, filepath.Join(outDir, "forensics.jsonl"), mustJSONLine(t, irec))
			}
		}
	}
}

// TestE2EHarnessAcoes chama RequestContainmentAction/RollbackAction no Core
// real (mesmas mensagens que a API derivaria) e regista os resultados em JSONL.
// Uso: FCF_E2E=1 FCF_E2E_ACTIONS=<jsonl requests> FCF_E2E_OUT=<dir>
func TestE2EHarnessAcoes(t *testing.T) {
	if os.Getenv("FCF_E2E") != "1" {
		t.Skip("harness E2E (Passo 9): definir FCF_E2E=1 + FCF_E2E_ACTIONS=<jsonl> + FCF_E2E_OUT=<dir>")
	}
	actionsPath := os.Getenv("FCF_E2E_ACTIONS")
	outDir := os.Getenv("FCF_E2E_OUT")
	if actionsPath == "" || outDir == "" {
		t.Fatal("FCF_E2E_ACTIONS e FCF_E2E_OUT obrigatórios")
	}
	endpoint := os.Getenv("FCF_CORE_ENDPOINT")
	if endpoint == "" {
		endpoint = "127.0.0.1:50051"
	}
	os.Setenv("FCF_CORE_INSECURE", "1")
	fwd, err := newForwarder(endpoint)
	if err != nil {
		t.Fatalf("forwarder: %v", err)
	}
	defer fwd.close()
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		t.Fatal(err)
	}
	outPath := filepath.Join(outDir, "actions_results.jsonl")
	_ = os.WriteFile(outPath, nil, 0o600)

	type actionReq struct {
		Op                      string            `json:"op"` // "action" | "rollback"
		DecisionID              string            `json:"decision_id"`
		ActionType              string            `json:"action_type"`
		Target                  string            `json:"target"`
		Params                  map[string]string `json:"params"`
		LegalAuthorizationToken string            `json:"legal_authorization_token"`
		ScopeAllowlist          []string          `json:"scope_allowlist"`
		RollbackPlan            string            `json:"rollback_plan"`
		ClientID                string            `json:"client_id"`
		Tag                     string            `json:"tag"`
		ActionID                string            `json:"action_id"`
		CaseID                  string            `json:"case_id"`
		Reason                  string            `json:"reason"`
	}
	raw, err := os.ReadFile(actionsPath)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var a actionReq
		if err := json.Unmarshal([]byte(line), &a); err != nil {
			t.Fatalf("linha %d: %v", i+1, err)
		}
		if a.Params == nil {
			a.Params = map[string]string{}
		}
		switch a.Op {
		case "rollback":
			res, err := fwd.rollbackAction(ctx, &corepb.RollbackRequest{
				ActionId: a.ActionID, DecisionId: a.DecisionID, CaseId: a.CaseID,
				ClientId: a.ClientID, Reason: a.Reason,
			})
			if err != nil {
				t.Fatalf("linha %d rollback: %v", i+1, err)
			}
			appendLine(t, outPath, mustJSONLine(t, map[string]any{
				"tag": a.Tag, "op": "rollback", "status": res.Status,
				"rolled_back": res.RolledBack, "detail": res.Detail, "action_ids": res.ActionIds,
			}))
		case "", "action":
			res, err := fwd.requestContainmentAction(ctx, &corepb.ContainmentActionRequest{
				DecisionId: a.DecisionID, ActionType: a.ActionType, Target: a.Target,
				Params: a.Params, LegalAuthorizationToken: a.LegalAuthorizationToken,
				ScopeAllowlist: a.ScopeAllowlist, RollbackPlan: a.RollbackPlan, ClientId: a.ClientID,
			})
			if err != nil {
				t.Fatalf("linha %d ação: %v", i+1, err)
			}
			appendLine(t, outPath, mustJSONLine(t, map[string]any{
				"tag": a.Tag, "op": "action", "status": res.Status, "action_id": res.ActionId,
				"decision_log_ref": res.DecisionLogRef, "reversible": res.Reversible,
				"reversibility_plan": res.ReversibilityPlan, "client_id": res.ClientId,
				"forensic_ref": res.ForensicRef,
			}))
		default:
			t.Fatalf("linha %d: op desconhecido %q (esperado \"action\"|\"rollback\")", i+1, a.Op)
		}
	}
}
