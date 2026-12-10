package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	corepb "github.com/fcf/pipeline/kafka/internal/corepb"
	"github.com/segmentio/kafka-go"
)

const t0 = int64(1_700_000_000_000)

func ev(id, kind, payload string, sev int, ts int64) Event {
	return Event{
		EventID: id, ClientID: "client-01", Kind: kind, Source: "agent-01",
		Severity: sev, Payload: payload, SrcIP: "203.0.113.9",
		TimestampUtcMs: ts, Attributes: map[string]string{"host": "ws-01"},
	}
}

// Cadeia multi-etapa dentro da janela gera incidente com incident_id.
func TestCorrelatorKillChain(t *testing.T) {
	c := NewCorrelator(15*time.Minute, 3)
	if inc := c.Observe(ev("e1", "network_traffic", "port scan detected", 1, t0)); inc != nil {
		t.Fatal("1 estágio não devia emitir incidente")
	}
	if inc := c.Observe(ev("e2", "ueba_behavioral_event", "brute force login", 2, t0+60_000)); inc != nil {
		t.Fatal("2 estágios (< limiar 3) não deviam emitir")
	}
	inc := c.Observe(Event{
		EventID: "e3", ClientID: "client-01", Kind: "canary_hit", Source: "agent-01",
		Severity: 2, Payload: "canary touched", SrcIP: "203.0.113.9",
		CanaryID: "canary-001", TimestampUtcMs: t0 + 120_000,
		Attributes: map[string]string{"host": "ws-01"},
	})
	if inc == nil {
		t.Fatal("cadeia recon->brute->canary devia emitir incidente")
	}
	if inc.IncidentID == "" {
		t.Fatal("incident_id vazio")
	}
	if inc.Host != "203.0.113.9" || inc.ClientID != "client-01" {
		t.Fatalf("chave de correlação errada: %+v", inc)
	}
	want := []Stage{StageRecon, StageBruteForce, StageCanary}
	if len(inc.Stages) != len(want) {
		t.Fatalf("stages = %v, want %v", inc.Stages, want)
	}
	for i := range want {
		if inc.Stages[i] != want[i] {
			t.Fatalf("stage[%d] = %s, want %s", i, inc.Stages[i], want[i])
		}
	}
	if inc.MaxSeverity != 2 || len(inc.EventIDs) != 3 {
		t.Fatalf("incidente incompleto: %+v", inc)
	}
	pev := inc.ToEvent()
	if pev.Kind != "anomaly" || pev.Attributes["incident_id"] != inc.IncidentID {
		t.Fatalf("ToEvent inválido: %+v", pev)
	}
	// Janela fechada após emissão: novo evento isolado não reemite.
	if inc2 := c.Observe(ev("e4", "network_traffic", "port scan", 1, t0+180_000)); inc2 != nil {
		t.Fatal("após emitir, 1 estágio não devia reemitir")
	}
}

// Fora da janela temporal, eventos não se correlacionam.
func TestCorrelatorWindowExpiry(t *testing.T) {
	c := NewCorrelator(time.Minute, 2)
	c.Observe(ev("a1", "network_traffic", "port scan", 1, t0))
	inc := c.Observe(ev("a2", "canary_hit", "touched", 2, t0+10*time.Minute.Milliseconds()))
	if inc != nil {
		t.Fatal("eventos fora da janela não deviam correlacionar")
	}
	// a2 reabre a janela só com `canary`; a3 (recon, +30s) completa a cadeia
	// de 2 estágios e emite — é esse o comportamento esperado da nova janela.
	if inc := c.Observe(ev("a3", "network_traffic", "port scan", 1, t0+10*time.Minute.Milliseconds()+30_000)); inc == nil {
		t.Fatal("cadeia dentro da janela devia correlacionar")
	}
}

// Entidades/hosts diferentes nunca se misturam.
func TestCorrelatorSeparatesHostsAndTenants(t *testing.T) {
	c := NewCorrelator(15*time.Minute, 2)
	e := ev("h1", "network_traffic", "port scan", 1, t0)
	e.SrcIP = "198.51.100.1"
	c.Observe(e)
	// Mesmo host, outro tenant: não correlaciona com o primeiro.
	other := ev("h2", "canary_hit", "touched", 2, t0+1000)
	other.ClientID = "client-02"
	other.SrcIP = "198.51.100.1"
	if inc := c.Observe(other); inc != nil {
		t.Fatal("tenant diferente não devia correlacionar")
	}
	// Mesmo tenant, outro host: também não.
	other2 := ev("h3", "canary_hit", "touched", 2, t0+2000)
	other2.SrcIP = "198.51.100.2"
	if inc := c.Observe(other2); inc != nil {
		t.Fatal("host diferente não devia correlacionar")
	}
}

// Fontes TI fora da allowlist NUNCA são consultadas (lookup nem é chamado).
func TestThreatIntelAllowlistEnforced(t *testing.T) {
	allowed := map[string]bool{}
	lookup := func(indicator, source string) (TIContext, error) {
		allowed[source] = true
		return TIContext{Indicator: indicator, Source: source, Reputation: "malicious",
			ASN: "AS12345", BGPPrefix: "203.0.113.0/24", Geo: "XX", AbuseContact: "abuse@isp.example"}, nil
	}
	eng := NewThreatIntelEngine([]string{"ti.internal.example"}, lookup)
	got := eng.Enrich("203.0.113.9", []string{"evil.example.com", "ti.internal.example", "TI.INTERNAL.EXAMPLE"})
	if len(got) != 2 {
		t.Fatalf("só fontes permitidasdeviam ser consultadas: %v (consultadas: %v)", got, allowed)
	}
	if allowed["evil.example.com"] {
		t.Fatal("fonte fora da allowlist foi consultada")
	}
	for _, ctx := range got {
		if ctx.Reputation != "malicious" || ctx.AbuseContact == "" {
			t.Fatalf("contexto TI incompleto: %+v", ctx)
		}
	}
	// Allowlist vazia = nada consultado (fail-closed).
	eng2 := NewThreatIntelEngine(nil, lookup)
	if got := eng2.Enrich("203.0.113.9", []string{"ti.internal.example"}); len(got) != 0 {
		t.Fatalf("sem allowlist devia devolver vazio: %v", got)
	}
}

// Publicação em `decisions` carrega decision_id, score, rationale XAI e forense.
func TestDecisionRecordPublication(t *testing.T) {
	e := ev("evt-cadeia", "anomaly", "cadeia", 2, t0)
	e.Attributes["incident_id"] = "inc-client-01-203.0.113.9-1-1"
	e.Attributes["forensic_ref"] = "forensic:11111111-2222-3333-4444-555555555555"
	d := &corepb.Decision{
		DecisionId: "dec-123", Approved: true, Confidence: 0.91,
		Rationale: "cadeia multi-etapa [stage=initial-access]", MatchedRuleId: "rule-critical-severity",
		AuditLogRef: "core/decision_log/decisions.jsonl", DecisionSignature: "hmac256:abc",
		ClientId: "client-01", AttackStage: "initial-access", Ttps: []string{"T1189"},
	}
	rec := DecisionRecordFrom(e, d)
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("serializar registo: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("registo inválido: %v", err)
	}
	for _, k := range []string{"event_id", "client_id", "decision_id", "approved", "confidence", "rationale", "incident_id", "forensic_ref", "published_at_ms"} {
		v, ok := m[k]
		if !ok || v == nil || v == "" {
			t.Fatalf("campo %q ausente/vazio no registo decisions: %s", k, b)
		}
	}
	if m["decision_id"] != "dec-123" || m["confidence"].(float64) < 0.9 {
		t.Fatalf("decisão/score errados: %s", b)
	}
}

// Prioridade: WARNING/CRITICAL são prioritários; INFO não.
func TestPrioritySeverity(t *testing.T) {
	if !IsPrioritySeverity(2) || !IsPrioritySeverity(1) {
		t.Fatal("WARNING/CRITICAL deviam ser prioritários")
	}
	if IsPrioritySeverity(0) {
		t.Fatal("INFO não devia ser prioritário")
	}
}

// canary_hit (Passo 3) está na allowlist estrita de kinds.
func TestCanaryHitAllowed(t *testing.T) {
	e := ev("c1", "canary_hit", "touched", 2, t0)
	e.CanaryID = "canary-001"
	if err := Validate(e); err != nil {
		t.Fatalf("canary_hit devia ser aceite: %v", err)
	}
}

// Tópicos por defeito do Passo 4.
func TestTopicDefaults(t *testing.T) {
	t.Setenv("FCF_KAFKA_TOPIC", "")
	t.Setenv("FCF_KAFKA_CORRELATED_TOPIC", "")
	t.Setenv("FCF_KAFKA_DECISIONS_TOPIC", "")
	t.Setenv("FCF_KAFKA_FORENSICS_TOPIC", "")
	if KafkaTopic() != "telemetry.raw" || CorrelatedTopic() != "telemetry.correlated" ||
		DecisionsTopic() != "decisions" || ForensicsTopic() != "forensics.artifacts" {
		t.Fatalf("tópicos por defeito errados: %s %s %s %s", KafkaTopic(), CorrelatedTopic(), DecisionsTopic(), ForensicsTopic())
	}
}

// fakeWriter captura as mensagens publicadas (sem broker real).
type fakeWriter struct {
	msgs []kafka.Message
	err  error
}

func (f *fakeWriter) WriteMessages(_ context.Context, msgs ...kafka.Message) error {
	if f.err != nil {
		return f.err
	}
	f.msgs = append(f.msgs, msgs...)
	return nil
}

func (f *fakeWriter) Close() error { return nil }

// PublishForensic: com forensic_ref publica em forensics.artifacts (chave = ref);
// sem ref é no-op. E PublishDecision publica em decisions com chave = decision_id.
func TestPublishForensicAndDecision(t *testing.T) {
	ctx := context.Background()
	fw := &fakeWriter{}
	pub := &KafkaPublisher{writer: fw}

	base := DecisionRecord{EventID: "evt-9", ClientID: "client-01", Kind: "anomaly",
		Severity: 2, DecisionID: "dec-9", Approved: true, Confidence: 0.9}
	if err := pub.PublishForensic(ctx, "forensics.artifacts", base); err != nil {
		t.Fatalf("sem forensic_ref devia ser no-op sem erro: %v", err)
	}
	if len(fw.msgs) != 0 {
		t.Fatalf("sem forensic_ref nada devia ser publicado, veio %d msgs", len(fw.msgs))
	}

	withRef := base
	withRef.ForensicRef = "forensic:abc-123"
	withRef.IncidentID = "inc-client-01-203.0.113.9-1-1"
	if err := pub.PublishDecision(ctx, "decisions", withRef); err != nil {
		t.Fatalf("PublishDecision: %v", err)
	}
	if err := pub.PublishForensic(ctx, "forensics.artifacts", withRef); err != nil {
		t.Fatalf("PublishForensic: %v", err)
	}
	if len(fw.msgs) != 2 {
		t.Fatalf("esperadas 2 mensagens (decisions + forensics), vieram %d", len(fw.msgs))
	}
	dec, forensic := fw.msgs[0], fw.msgs[1]
	if dec.Topic != "decisions" || string(dec.Key) != "dec-9" {
		t.Fatalf("decisions: topic=%q key=%q", dec.Topic, dec.Key)
	}
	if forensic.Topic != "forensics.artifacts" || string(forensic.Key) != "forensic:abc-123" {
		t.Fatalf("forensics: topic=%q key=%q", forensic.Topic, forensic.Key)
	}
	var rec DecisionRecord
	if err := json.Unmarshal(forensic.Value, &rec); err != nil {
		t.Fatalf("payload forensics inválido: %v", err)
	}
	if rec.ForensicRef != "forensic:abc-123" || rec.DecisionID != "dec-9" || rec.IncidentID == "" {
		t.Fatalf("registo forense incompleto: %+v", rec)
	}
	if !strings.Contains(string(dec.Value), `"forensic_ref":"forensic:abc-123"`) {
		t.Fatalf("decisions sem forensic_ref propagado: %s", dec.Value)
	}
}

// Erro do writer propaga (não é engolido) nas publicações.
func TestPublishPropagatesWriterError(t *testing.T) {
	pub := &KafkaPublisher{writer: &fakeWriter{err: fmt.Errorf("broker down")}}
	rec := DecisionRecord{EventID: "e1", DecisionID: "d1", ForensicRef: "forensic:x"}
	if err := pub.PublishDecision(context.Background(), "decisions", rec); err == nil {
		t.Fatal("PublishDecision devia propagar erro do writer")
	}
	if err := pub.PublishForensic(context.Background(), "forensics.artifacts", rec); err == nil {
		t.Fatal("PublishForensic devia propagar erro do writer")
	}
}
