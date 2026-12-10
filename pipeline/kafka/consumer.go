// consumer — consumidor de eventos Kafka do pipeline.
// Lê mensagens do tópico Kafka, valida-as e encaminha os válidos para o Core via gRPC.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"time"

	corepb "github.com/fcf/pipeline/kafka/internal/corepb"
	"github.com/segmentio/kafka-go"
)

// KafkaConsumer encapsula o leitor Kafka e o forwarder para o Core.
type KafkaConsumer struct {
	reader          *kafka.Reader
	forward         *forwarder
	correlator      *Correlator
	tiEngine        *ThreatIntelEngine
	tiSources       []string
	publisher       *KafkaPublisher
	topic           string
	group           string
	correlatedTopic string
	decisionsTopic  string
	forensicsTopic  string
}

// newKafkaConsumer cria um novo consumidor Kafka configurado com o reader
// (lê do tópico + consumer group) e um forwarder para o Core.
func newKafkaConsumer(brokers []string, topic, group string, fwd *forwarder) (*KafkaConsumer, error) {
	reader := kafka.NewReader(kafka.ReaderConfig{
		Brokers:       brokers,
		GroupID:       group,
		Topic:         topic,
		MinBytes:      10e3, // 10KB
		MaxBytes:      10e6, // 10MB
		QueueCapacity: 100,
	})

	return &KafkaConsumer{
		reader:          reader,
		forward:         fwd,
		correlator:      NewCorrelator(CorrelationWindow(), 3),
		tiEngine:        DefaultThreatIntelEngine(),
		tiSources:       ThreatIntelAllowlist(),
		publisher:       NewKafkaPublisher(brokers),
		topic:           topic,
		group:           group,
		correlatedTopic: CorrelatedTopic(),
		decisionsTopic:  DecisionsTopic(),
		forensicsTopic:  ForensicsTopic(),
	}, nil
}

// run inicia o loop de consumo de mensagens.
// Para cada mensagem: deserializa JSON, valida, encaminha para o Core,
// e registra o resultado (sucesso / erro / evento inválido descartado).
func (c *KafkaConsumer) run(ctx context.Context) error {
	log.Printf("consumidor Kafka iniciado: topic=%s group=%s", c.topic, c.group)

	for {
		select {
		case <-ctx.Done():
			log.Printf("consumidor Kafka encerrado por contexto")
			return ctx.Err()
		default:
		}

		msg, err := c.reader.ReadMessage(ctx)
		if err != nil {
			if err == context.Canceled || err == context.DeadlineExceeded {
				return nil
			}
			log.Printf("erro ao ler mensagem do Kafka: %v", err)
			time.Sleep(500 * time.Millisecond)
			continue
		}

		event := Event{}
		dec := json.NewDecoder(bytes.NewReader(msg.Value))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&event); err != nil {
			log.Printf("evento com formato inválido (offset=%d): %v", msg.Offset, err)
			continue
		}

		// Validação do evento.
		if err := Validate(event); err != nil {
			log.Printf("evento inválido descartado (offset=%d): %v", msg.Offset, err)
			continue
		}

		// Converte para NormalizedEvent (proto) e envia para o Core.
		// Eventos HIGH/CRITICAL têm prioridade; a decisão é sempre registada.
		pb := toProtoEvent(event)

		decision, err := c.forward.forward(ctx, &pb)
		if err != nil {
			log.Printf("falha ao encaminhar evento %s para core: %v", event.EventID, err)
			continue
		}

		log.Printf(
			"evento encaminhado com sucesso (id=%s, kind=%s, severity=%s, client=%s) -> decisão aprovada=%v confiança=%.2f auditoria=%s",
			event.EventID,
			event.Kind,
			SeverityLabel(event.Severity),
			event.ClientID,
			decision.Approved,
			decision.Confidence,
			decision.AuditLogRef,
		)

		// Auditoria: publica decisão (id, score, rationale XAI, forense) em `decisions`.
		if c.publisher != nil {
			rec := DecisionRecordFrom(event, decision)
			if err := c.publisher.PublishDecision(ctx, c.decisionsTopic, rec); err != nil {
				log.Printf("aviso: falha ao publicar decisão %s: %v", rec.DecisionID, err)
			}
			if err := c.publisher.PublishForensic(ctx, c.forensicsTopic, rec); err != nil {
				log.Printf("aviso: falha ao publicar forensic %s: %v", rec.ForensicRef, err)
			}
		}

		// Correlação temporal de kill chain + Threat Intel (allowlist).
		if c.correlator != nil {
			if inc := c.correlator.Observe(event); inc != nil {
				c.handleIncident(ctx, event, *inc)
			}
		}
	}
}

// handleIncident enriquece a cadeia com TI (só fontes permitidas), publica em
// telemetry.correlated e encaminha o evento correlacionado ao Core.
func (c *KafkaConsumer) handleIncident(ctx context.Context, trigger Event, inc CorrelatedIncident) {
	if c.tiEngine != nil && len(c.tiSources) > 0 {
		for _, ind := range IndicatorsOf(trigger) {
			inc.ThreatIntel = append(inc.ThreatIntel, c.tiEngine.Enrich(ind, c.tiSources)...)
		}
	}
	log.Printf("cadeia correlacionada %s (%s) em %s -> %s", inc.IncidentID, joinStages(inc.Stages), inc.Host, c.correlatedTopic)
	if c.publisher != nil {
		if err := c.publisher.PublishIncident(ctx, c.correlatedTopic, inc); err != nil {
			log.Printf("aviso: falha ao publicar incidente %s: %v", inc.IncidentID, err)
		}
	}
	pev := inc.ToEvent()
	if ref := trigger.Attributes["forensic_ref"]; ref != "" {
		pev.Attributes["forensic_ref"] = ref
	}
	if IsPrioritySeverity(pev.Severity) {
		log.Printf("cadeia %s prioritária (severidade %d) -> Core", inc.IncidentID, pev.Severity)
	}
	pb := toProtoEvent(pev)
	if dec, err := c.forward.forward(ctx, &pb); err != nil {
		log.Printf("aviso: falha ao encaminhar cadeia %s: %v", inc.IncidentID, err)
	} else if c.publisher != nil {
		rec := DecisionRecordFrom(pev, dec)
		if err := c.publisher.PublishDecision(ctx, c.decisionsTopic, rec); err != nil {
			log.Printf("aviso: falha ao publicar decisão da cadeia %s: %v", inc.IncidentID, err)
		}
		if err := c.publisher.PublishForensic(ctx, c.forensicsTopic, rec); err != nil {
			log.Printf("aviso: falha ao publicar forensic %s da cadeia %s: %v", rec.ForensicRef, inc.IncidentID, err)
		}
	}
}

// toProtoEvent mapeia o Event JSON para NormalizedEvent (proto completo).
func toProtoEvent(event Event) corepb.NormalizedEvent {
	return corepb.NormalizedEvent{
		EventId: event.EventID, ClientId: event.ClientID, Kind: event.Kind,
		Source: event.Source, Severity: corepb.Severity(event.Severity),
		Attributes: event.Attributes, Payload: event.Payload,
		SrcIp: event.SrcIP, SrcPort: event.SrcPort, DstIp: event.DstIP, DstPort: event.DstPort,
		Protocol: event.Protocol, TimestampUtcMs: event.TimestampUtcMs,
		CanaryId: event.CanaryID, MacAddress: event.MacAddress,
		EvidenceHashSha256: event.EvidenceHashSha256,
	}
}

// close fecha o reader Kafka.
func (c *KafkaConsumer) close() error {
	return c.reader.Close()
}
