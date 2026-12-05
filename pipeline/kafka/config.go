// config — configuração do consumidor Kafka do pipeline.
// Lê variáveis de ambiente e ficheiro opcional config/config.yaml.
package main

import (
	"os"
	"strconv"
	"strings"
)

// KafkaBroker devolve os brokers configurados (separados por vírgula).
func KafkaBroker() string {
	if v := os.Getenv("FCF_KAFKA_BROKER"); v != "" {
		return v
	}
	return "localhost:9092"
}

// KafkaTopic devolve o tópico de eventos.
func KafkaTopic() string {
	if v := os.Getenv("FCF_KAFKA_TOPIC"); v != "" {
		return v
	}
	return "events"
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