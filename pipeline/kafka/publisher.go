// publisher — publicação de decisões/cadeias nos tópicos Kafka (Passo 4).
//
// Abstrai o writer por uma interface para testes sem broker real:
//   - telemetry.correlated: cadeias correlacionadas (CorrelatedIncident)
//   - decisions: decisões do Core (decision_id, score, rationale XAI,
//     pedidos forenses) para auditoria, ML e /forensics
//   - forensics.artifacts: registo da decisão quando há forensic_ref
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	corepb "github.com/fcf/pipeline/kafka/internal/corepb"
	"github.com/segmentio/kafka-go"
)

// MessagePublicavel é o mínimo publicável (compatível com kafka.Message).
type MessagePublicavel interface {
	ToKafkaMessage() kafka.Message
}

// messageWriter é o mínimo do kafka.Writer usado pelo publisher
// (permite fakes em testes, sem broker real).
type messageWriter interface {
	WriteMessages(ctx context.Context, msgs ...kafka.Message) error
	Close() error
}

// KafkaPublisher publica mensagens nos tópicos configurados.
type KafkaPublisher struct {
	writer messageWriter
}

// NewKafkaPublisher cria o publisher para os brokers dados.
func NewKafkaPublisher(brokers []string) *KafkaPublisher {
	w := &kafka.Writer{
		Addr:         kafka.TCP(brokers...),
		Balancer:     &kafka.Hash{},
		BatchTimeout: 10 * time.Millisecond,
	}
	// Prompt 11: TLS/SASL via env quando configurado.
	if tr, _ := kafkaTransport(); tr != nil {
		w.Transport = tr
	}
	return &KafkaPublisher{writer: w}
}

// PublishMessage escreve uma mensagem no tópico indicado.
func (p *KafkaPublisher) PublishMessage(ctx context.Context, topic string, msg kafka.Message) error {
	if p == nil || p.writer == nil {
		return fmt.Errorf("publisher não inicializado")
	}
	msg.Topic = topic
	return p.writer.WriteMessages(ctx, msg)
}

// PublishSerializavel publica qualquer valor JSON-serializável.
func (p *KafkaPublisher) PublishSerializavel(ctx context.Context, topic, key string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("serializar mensagem: %w", err)
	}
	return p.PublishMessage(ctx, topic, kafka.Message{Key: []byte(key), Value: b})
}

// PublishIncident publica a cadeia correlacionada em telemetry.correlated.
func (p *KafkaPublisher) PublishIncident(ctx context.Context, topic string, inc CorrelatedIncident) error {
	return p.PublishSerializavel(ctx, topic, inc.IncidentID, inc)
}

// close encerra o writer.
func (p *KafkaPublisher) close() {
	if p != nil && p.writer != nil {
		_ = p.writer.Close()
	}
}

// DecisionRecord é o registo publicado em `decisions` para auditoria/ML/forensics.
type DecisionRecord struct {
	EventID           string            `json:"event_id"`
	ClientID          string            `json:"client_id"`
	Kind              string            `json:"kind"`
	Severity          int               `json:"severity"`
	DecisionID        string            `json:"decision_id"`
	Approved          bool              `json:"approved"`
	Confidence        float32           `json:"confidence"`
	Rationale         string            `json:"rationale,omitempty"`
	MatchedRuleID     string            `json:"matched_rule_id,omitempty"`
	AuditLogRef       string            `json:"audit_log_ref,omitempty"`
	DecisionSignature string            `json:"decision_signature,omitempty"`
	AttackStage       string            `json:"attack_stage,omitempty"`
	TTPs              []string          `json:"ttps,omitempty"`
	IncidentID        string            `json:"incident_id,omitempty"`
	ForensicRef       string            `json:"forensic_ref,omitempty"`
	Attributes        map[string]string `json:"attributes,omitempty"`
	PublishedAtMs     int64             `json:"published_at_ms"`
}

// DecisionRecordFrom constrói o registo a partir do evento + decisão do Core.
// Propaga do evento: incident_id (cadeia correlacionada) e forensic_ref
// (pedido forense associado, ex.: capture_forensic_snapshot do Core).
func DecisionRecordFrom(e Event, d *corepb.Decision) DecisionRecord {
	rec := DecisionRecord{
		EventID: e.EventID, ClientID: e.ClientID, Kind: e.Kind, Severity: e.Severity,
		IncidentID: incFromAttrs(e), ForensicRef: e.Attributes["forensic_ref"],
		Attributes: e.Attributes, PublishedAtMs: time.Now().UnixMilli(),
	}
	if d == nil {
		return rec
	}
	rec.DecisionID = d.DecisionId
	rec.Approved = d.Approved
	rec.Confidence = d.Confidence
	rec.Rationale = d.Rationale
	rec.MatchedRuleID = d.MatchedRuleId
	rec.AuditLogRef = d.AuditLogRef
	rec.DecisionSignature = d.DecisionSignature
	rec.AttackStage = d.AttackStage
	rec.TTPs = d.Ttps
	return rec
}

func incFromAttrs(e Event) string {
	return e.Attributes["incident_id"]
}

// IsPrioritySeverity: HIGH/CRITICAL (WARNING/CRITICAL no enum do Core têm
// prioridade de encaminhamento/publicação imediata).
func IsPrioritySeverity(sev int) bool { return sev >= 1 }

// PublishDecision publica o registo no tópico decisions.
func (p *KafkaPublisher) PublishDecision(ctx context.Context, topic string, rec DecisionRecord) error {
	key := rec.DecisionID
	if key == "" {
		key = rec.EventID
	}
	log.Printf("decisão %s (evento %s, aprovada=%v) -> %s", rec.DecisionID, rec.EventID, rec.Approved, topic)
	return p.PublishSerializavel(ctx, topic, key, rec)
}

// PublishForensic publica o registo em forensics.artifacts quando existe
// pedido forense associado (forensic_ref). Sem ref = no-op (sem ruído no tópico).
func (p *KafkaPublisher) PublishForensic(ctx context.Context, topic string, rec DecisionRecord) error {
	if rec.ForensicRef == "" {
		return nil
	}
	log.Printf("forensic %s (decisão %s, evento %s) -> %s", rec.ForensicRef, rec.DecisionID, rec.EventID, topic)
	return p.PublishSerializavel(ctx, topic, rec.ForensicRef, rec)
}
