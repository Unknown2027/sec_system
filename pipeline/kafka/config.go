// config — configuração do consumidor Kafka do pipeline.
// Lê variáveis de ambiente e ficheiro opcional config/config.yaml.
package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// KafkaBroker devolve os brokers configurados (separados por vírgula).
func KafkaBroker() string {
	if v := os.Getenv("FCF_KAFKA_BROKER"); v != "" {
		return v
	}
	return "localhost:9092"
}

// KafkaTopic devolve o tópico de eventos brutos (telemetria).
func KafkaTopic() string {
	if v := os.Getenv("FCF_KAFKA_TOPIC"); v != "" {
		return v
	}
	return "telemetry.raw"
}

// CorrelatedTopic devolve o tópico de cadeias correlacionadas.
func CorrelatedTopic() string {
	if v := os.Getenv("FCF_KAFKA_CORRELATED_TOPIC"); v != "" {
		return v
	}
	return "telemetry.correlated"
}

// DecisionsTopic devolve o tópico de auditoria de decisões.
func DecisionsTopic() string {
	if v := os.Getenv("FCF_KAFKA_DECISIONS_TOPIC"); v != "" {
		return v
	}
	return "decisions"
}

// ForensicsTopic devolve o tópico de artefactos forenses.
func ForensicsTopic() string {
	if v := os.Getenv("FCF_KAFKA_FORENSICS_TOPIC"); v != "" {
		return v
	}
	return "forensics.artifacts"
}

// CorrelationWindow lê a janela temporal de correlação (segundos).
func CorrelationWindow() time.Duration {
	return time.Duration(IntEnv("FCF_CORRELATION_WINDOW_SECS", 900)) * time.Second
}

// ThreatIntelAllowlist lê as fontes TI permitidas (CSV de hosts).
func ThreatIntelAllowlist() []string {
	if v := strings.TrimSpace(os.Getenv("FCF_THREAT_INTEL_ALLOWLIST")); v != "" {
		return splitCSV(v)
	}
	return nil
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// KafkaGroup devolve o consumer group id.
func KafkaGroup() string {
	if v := os.Getenv("FCF_KAFKA_GROUP"); v != "" {
		return v
	}
	return "fcf-pipeline"
}

// CoreEndpoint devolve o endereço do serviço Core (gRPC).
func CoreEndpoint() string {
	if v := os.Getenv("FCF_CORE_ENDPOINT"); v != "" {
		return v
	}
	return "[::1]:50051"
}

// BoolEnv devolve true se a variável de ambiente estiver definida e não vazia.
func BoolEnv(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	switch strings.ToLower(v) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

// IntEnv lê um inteiro da variável de ambiente, com default.
func IntEnv(key string, def int) int {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return def
	}
	return n
}
