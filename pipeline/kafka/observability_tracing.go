// observability_tracing — Prompt 11: spans OTLP/HTTP best-effort (std-lib).
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

// otelEnabled indica se FCF_OTEL_ENABLED liga o exportador OTLP/HTTP.
func otelEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("FCF_OTEL_ENABLED")))
	return v == "1" || v == "true" || v == "yes"
}

// otelEndpoint devolve host:porta do collector (default otel-collector:4318 HTTP).
func otelEndpoint() string {
	if v := strings.TrimSpace(os.Getenv("FCF_OTEL_ENDPOINT")); v != "" {
		return v
	}
	return "otel-collector:4318"
}

func traceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func spanID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// emitSpan publica um span mínimo no formato OTLP/JSON. Best-effort:
// falhas de rede nunca afetam o caminho crítico do pipeline.
func emitSpan(ctx context.Context, name string, start time.Time) {
	if !otelEnabled() {
		return
	}
	now := time.Now()
	payload := map[string]any{
		"resourceSpans": []any{map[string]any{
			"resource": map[string]any{"attributes": []any{
				map[string]any{"key": "service.name", "value": map[string]any{"stringValue": "fcf-pipeline"}},
			}},
			"scopeSpans": []any{map[string]any{
				"scope": map[string]any{"name": "fcf-pipeline"},
				"spans": []any{map[string]any{
					"traceId":           traceID(),
					"spanId":            spanID(),
					"name":              name,
					"kind":              3, // SPAN_KIND_CLIENT
					"startTimeUnixNano": fmt.Sprintf("%d", start.UnixNano()),
					"endTimeUnixNano":   fmt.Sprintf("%d", now.UnixNano()),
					"status":            map[string]any{"code": 1},
				}},
			}},
		}},
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	url := "http://" + otelEndpoint() + "/v1/traces"
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return
	}
	_ = resp.Body.Close()
}
