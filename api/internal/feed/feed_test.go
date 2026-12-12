package feed

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/fcf/api/internal/store"
)

func writeJSONL(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMergeCorrelatedWithDecisions(t *testing.T) {
	corr := []Correlated{{
		IncidentID: "inc-a", ClientID: "tenant-a", Host: "WS-01",
		Stages: []string{"recon", "brute_force"}, EventIDs: []string{"e1", "e2"},
		MaxSeverity: 1, StartedAtMs: 1000, LastAtMs: 2000,
	}}
	decs := []Decision{
		{EventID: "e1", ClientID: "tenant-a", DecisionID: "d1", Approved: false,
			Confidence: 0.4, Rationale: "fraco", IncidentID: "inc-a", PublishedAtMs: 1500},
		{EventID: "incident:inc-a", ClientID: "tenant-a", DecisionID: "d2", Approved: true,
			Confidence: 0.93, Rationale: "cadeia multi-etapa", MatchedRuleID: "canary-high-ml",
			AttackStage: "initial-access", TTPs: []string{"T1110"}, Severity: intp(2),
			PublishedAtMs: 3000},
		// Decisão sem incident_id => incidente determinístico por evento.
		{EventID: "evt-solo", ClientID: "tenant-a", DecisionID: "d3", Approved: true,
			Confidence: 0.9, Rationale: "canary", PublishedAtMs: 4000},
		// Outro tenant com o mesmo incident_id não se mistura.
		{EventID: "e9", ClientID: "tenant-b", DecisionID: "d9", Approved: false,
			Confidence: 0.2, IncidentID: "inc-a", PublishedAtMs: 5000},
	}
	incs := Merge(corr, decs)
	byKey := map[string]*store.Incident{}
	for _, inc := range incs {
		byKey[inc.ClientID+"/"+inc.ID] = inc
	}
	a := byKey["tenant-a/inc-a"]
	if a == nil {
		t.Fatalf("inc-a do tenant-a em falta: %v", incs)
	}
	if a.DecisionID != "d2" || a.MLScore != 0.93 || a.Approved != true ||
		a.Rationale != "cadeia multi-etapa" || a.AttackStage != "initial-access" ||
		a.Severity != 2 || len(a.DecisionIDs) != 2 || a.LastSeenMs != 3000 {
		t.Fatalf("merge errado: %+v", a)
	}
	if len(a.EventIDs) < 2 {
		t.Fatalf("event_ids incompletos: %v", a.EventIDs)
	}
	solo := byKey["tenant-a/evt:evt-solo"]
	if solo == nil || solo.Severity != 2 {
		t.Fatalf("incidente solo errado: %+v", solo)
	}
	b := byKey["tenant-b/inc-a"]
	if b == nil || b.DecisionID != "d9" {
		t.Fatalf("isolamento por tenant falhou: %+v", b)
	}
}

func intp(n int) *int { return &n }

func TestReadJSONLMalformedIsError(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "bad.jsonl")
	writeJSONL(t, p, "{\"ok\":1}\n{isto nao e json}\n")
	if _, err := ReadJSONL[Decision](p); err == nil {
		t.Fatal("linha malformada deve ser erro (fail-closed)")
	}
	// Ficheiro inexistente = vazio (warm-up), não erro.
	if got, err := ReadJSONL[Decision](filepath.Join(dir, "nope.jsonl")); err != nil || len(got) != 0 {
		t.Fatalf("inexistente deve ser vazio sem erro: %v %v", got, err)
	}
}

func TestIngestPreservesStatusAndPublishesChanged(t *testing.T) {
	dir := t.TempDir()
	cp := filepath.Join(dir, "correlated.jsonl")
	dp := filepath.Join(dir, "decisions.jsonl")
	writeJSONL(t, cp, "{\"incident_id\":\"inc-a\",\"client_id\":\"tenant-a\",\"host\":\"WS-01\",\"stages\":[\"recon\",\"brute_force\"],\"event_ids\":[\"e1\"],\"max_severity\":2,\"started_at_ms\":1000,\"last_seen_ms\":2000}\n")
	writeJSONL(t, dp, "{\"event_id\":\"incident:inc-a\",\"client_id\":\"tenant-a\",\"decision_id\":\"d1\",\"approved\":true,\"confidence\":0.9,\"rationale\":\"xai\",\"published_at_ms\":3000}\n")
	st := store.NewMemory()
	n, changed, err := Ingest(context.Background(), st, cp, dp)
	if err != nil || n != 1 || len(changed) != 1 {
		t.Fatalf("ingest1: n=%d changed=%d err=%v", n, len(changed), err)
	}
	// Triagem SOC sobrevive à reingestão.
	if _, ok, err := st.UpdateIncidentStatus(context.Background(), "tenant-a", "inc-a", "investigating"); !ok || err != nil {
		t.Fatalf("update status: ok=%v err=%v", ok, err)
	}
	_, changed2, err := Ingest(context.Background(), st, cp, dp)
	if err != nil || len(changed2) != 0 {
		t.Fatalf("reingestao sem alteracoes deve dar 0 changed: %d %v", len(changed2), err)
	}
	inc, found, _ := st.Incident(context.Background(), "tenant-a", "inc-a")
	if !found || inc.Status != "investigating" {
		t.Fatalf("status revertido pela reingestao: %+v", inc)
	}
}

func TestHubTenantIsolation(t *testing.T) {
	h := NewHub()
	chA, unsub := h.Subscribe("tenant-a")
	defer unsub()
	h.Publish(&store.Incident{ID: "x", ClientID: "tenant-b"})
	select {
	case got := <-chA:
		t.Fatalf("subscritor do tenant-a recebeu evento do tenant-b: %s", got)
	default:
	}
	h.Publish(&store.Incident{ID: "y", ClientID: "tenant-a"})
	select {
	case got := <-chA:
		if string(got) == "" {
			t.Fatal("evento vazio")
		}
	default:
		t.Fatal("evento do próprio tenant não chegou")
	}
}
