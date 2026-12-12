// kafka_transport — Prompt 11: transporte Kafka com SASL_SCRAM-SHA-512 +
// TLS (env), partilhado por Reader e Writer. Sem env = transporte plano
// (dev local); em produção o compose define FCF_KAFKA_TLS_CA + SASL.
//
// Env:
//   FCF_KAFKA_SASL_MECHANISM  - "SCRAM-SHA-512" (default quando há password)
//   FCF_KAFKA_SASL_USERNAME   - utilizador (fallback KAFKA_SASL_USERNAME)
//   FCF_KAFKA_SASL_PASSWORD   - password (fallback KAFKA_SASL_PASSWORD)
//   FCF_KAFKA_TLS_CA          - PEM da CA do broker (fallback KAFKA_CA_CERT)
//   FCF_KAFKA_TLS_SERVER_NAME - override SNI (default: hostname do broker)
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strings"

	"github.com/segmentio/kafka-go"
	"github.com/segmentio/kafka-go/sasl/scram"
)

// kafkaTransport constrói o *kafka.Transport (TLS+SASL) a partir do ambiente.
// Devolve (nil, nil) quando nenhuma credencial/TLS está configurado (plano).
func kafkaTransport() (*kafka.Transport, error) {
	user := firstEnv("FCF_KAFKA_SASL_USERNAME", "KAFKA_SASL_USERNAME")
	pass := firstEnv("FCF_KAFKA_SASL_PASSWORD", "KAFKA_SASL_PASSWORD")
	caPath := firstEnv("FCF_KAFKA_TLS_CA", "KAFKA_CA_CERT")

	var tlsCfg *tls.Config
	if caPath != "" {
		pem, err := os.ReadFile(caPath)
		if err != nil {
			return nil, fmt.Errorf("ler CA Kafka (%s): %w", caPath, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("CA Kafka (%s): nenhum certificado PEM válido", caPath)
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
		if sn := strings.TrimSpace(os.Getenv("FCF_KAFKA_TLS_SERVER_NAME")); sn != "" {
			tlsCfg.ServerName = sn
		}
	} else if user != "" || pass != "" {
		// SASL sem CA explícita: TLS com CAs do sistema (produção por omissão).
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}

	var mechanism kafka.SASLMechanism
	if user != "" && pass != "" {
		client, err := scram.Mechanism(scram.SHA512, user, pass)
		if err != nil {
			return nil, fmt.Errorf("mecanismo SASL: %w", err)
		}
		mechanism = client
	}

	if tlsCfg == nil && mechanism == nil {
		return nil, nil
	}
	return &kafka.Transport{TLS: tlsCfg, SASL: mechanism}, nil
}

func firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}
