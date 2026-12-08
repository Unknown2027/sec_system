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
	reader  *kafka.Reader
	forward *forwarder
	topic   string
	group   string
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
		reader:  reader,
		forward: fwd,
		topic:   topic,
		group:   group,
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
		pb := corepb.NormalizedEvent{
			EventId:    event.EventID,
			ClientId:   event.ClientID,
			Kind:       event.Kind,
			Source:     event.Source,
			Severity:   corepb.Severity(event.Severity),
			Attributes: event.Attributes,
			Payload:    event.Payload,
		}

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
	}
}

// close fecha o reader Kafka.
func (c *KafkaConsumer) close() error {
	return c.reader.Close()
}
