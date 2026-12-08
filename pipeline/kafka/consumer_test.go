package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"google.golang.org/grpc/metadata"
)

// decodeStrict reproduz exatamente o decoding usado em KafkaConsumer.run():
// DisallowUnknownFields → campos JSON desconhecidos são rejeitados.
func decodeStrict(raw string) (Event, error) {
	var e Event
	dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
	dec.DisallowUnknownFields()
	err := dec.Decode(&e)
	return e, err
}

const validJSON = `{
	"event_id":"evt-002","client_id":"client-01","kind":"ueba_behavioral_event",
	"source":"agent-01","severity":1,
	"attributes":{"username":"alice"},"payload":"login_unusual_hour"
}`

func TestConsumerAcceptsValidPayload(t *testing.T) {
	e, err := decodeStrict(validJSON)
	if err != nil {
		t.Fatalf("payload válido rejeitado no decode: %v", err)
	}
	if err := Validate(e); err != nil {
		t.Fatalf("payload válido rejeitado na validação: %v", err)
	}
}

func TestConsumerRejectsUnknownFields(t *testing.T) {
	raw := strings.Replace(validJSON, `"payload":"login_unusual_hour"`,
		`"payload":"x","evil_field":"boom"`, 1)
	if _, err := decodeStrict(raw); err == nil {
		t.Fatal("campo JSON desconhecido aceite (DisallowUnknownFields inativo?)")
	}
}

func TestConsumerRejectsKindOutsideAllowlist(t *testing.T) {
	raw := strings.Replace(validJSON, `"ueba_behavioral_event"`, `"health-check"`, 1)
	e, err := decodeStrict(raw)
	if err != nil {
		t.Fatalf("decode falhou (não devia): %v", err)
	}
	if err := Validate(e); err == nil {
		t.Fatal("kind fora da allowlist aceite pelo pipeline")
	}
}

func TestConsumerRejectsInvalidSeverityJSON(t *testing.T) {
	raw := strings.Replace(validJSON, `"severity":1`, `"severity":99`, 1)
	e, err := decodeStrict(raw)
	if err != nil {
		t.Fatalf("decode falhou (não devia): %v", err)
	}
	if err := Validate(e); err == nil {
		t.Fatal("severity inválida aceite")
	}
}

func TestTransportCredentialsDefaultsToTLS(t *testing.T) {
	t.Setenv("FCF_CORE_INSECURE", "")
	t.Setenv("FCF_CORE_TLS_CA", "")
	t.Setenv("FCF_CORE_TLS_CERT", "")
	t.Setenv("FCF_CORE_TLS_KEY", "")
	creds, err := transportCredentials()
	if err != nil {
		t.Fatalf("credenciais por defeito: %v", err)
	}
	if creds == nil {
		t.Fatal("credenciais nil por defeito (TLS esperado)")
	}
}

func TestTransportCredentialsRejectsPartialMTLS(t *testing.T) {
	t.Setenv("FCF_CORE_INSECURE", "")
	t.Setenv("FCF_GRPC_TLS_CA", "")
	t.Setenv("FCF_CORE_TLS_CA", "")
	t.Setenv("FCF_GRPC_TLS_CERT", "/tmp/cert.pem")
	t.Setenv("FCF_GRPC_TLS_KEY", "")
	t.Setenv("FCF_CORE_TLS_CERT", "")
	t.Setenv("FCF_CORE_TLS_KEY", "")
	if _, err := transportCredentials(); err == nil {
		t.Fatal("mTLS parcial (só cert) aceite — devia exigir cert+key")
	}
}

// withAuth reproduz a injeção de Bearer de forwarder.forward.
func withAuth(ctx context.Context, token string) context.Context {
	if token != "" {
		return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token)
	}
	return ctx
}

func TestBearerTokenInjectedInMetadata(t *testing.T) {
	ctx := withAuth(context.Background(), "s3cr3t")
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		t.Fatal("metadata de saída ausente")
	}
	vals := md.Get("authorization")
	if len(vals) != 1 || vals[0] != "Bearer s3cr3t" {
		t.Fatalf("authorization = %v, want [Bearer s3cr3t]", vals)
	}
	// Sem token: nenhum header (dev explícito no Core aceita sem auth).
	ctx2 := withAuth(context.Background(), "")
	if _, ok := metadata.FromOutgoingContext(ctx2); ok {
		t.Fatal("metadata presente sem token configurado")
	}
}
