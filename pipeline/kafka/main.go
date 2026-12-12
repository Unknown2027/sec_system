// main — ponto de entrada do consumidor Kafka do pipeline FCF.
// Lê eventos do tópico Kafka, valida e encaminha para o Core via gRPC.
// Termina graciosamente em SIGINT/SIGTERM.
//
// Uso:
//
//	FCF_KAFKA_BROKER=localhost:9092 FCF_CORE_ENDPOINT=[::1]:50051 go run .
//
// Variáveis de ambiente:
//
//	FCF_KAFKA_BROKER   - brokers Kafka (default: localhost:9092)
//	FCF_KAFKA_TOPIC    - tópico de eventos (default: telemetry.raw)
//	FCF_KAFKA_GROUP    - consumer group (default: fcf-pipeline)
//	FCF_CORE_ENDPOINT  - endpoint gRPC do Core (default: [::1]:50051)
//	FCF_CORRELATION_WINDOW_SECS    - janela de correlação (default: 900)
//	FCF_THREAT_INTEL_ALLOWLIST     - hosts TI permitidos (CSV, exclusivo)
package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	// Prompt 11: servidor /metrics (FCF_METRICS_ADDR, default :9090).
	startMetricsServer()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Configuração.
	brokers := strings.Split(KafkaBroker(), ",")
	topic := KafkaTopic()
	group := KafkaGroup()

	// Cria forwarder (conecta ao Core gRPC).
	log.Printf("conectando ao Core em %s...", CoreEndpoint())
	fwd, err := newDefaultForwarder()
	if err != nil {
		log.Fatalf("falha ao criar forwarder: %v", err)
	}
	defer fwd.close()

	// Cria consumidor Kafka.
	consumer, err := newKafkaConsumer(brokers, topic, group, fwd)
	if err != nil {
		log.Fatalf("falha ao criar consumidor Kafka: %v", err)
	}
	defer consumer.close()

	// Inicia loop de consumo.
	if err := consumer.run(ctx); err != nil && err != context.Canceled {
		log.Fatalf("erro fatal no consumidor: %v", err)
	}

	log.Println("consumidor Kafka do pipeline encerrado graciosamente")
}
