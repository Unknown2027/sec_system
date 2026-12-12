// tracing — Prompt 11: spans OTLP/HTTP best-effort (stdlib apenas).
package observability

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

// OTEL_enabled verifica FCF_OTEL_ENABLED.
func OTEL_enabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("FCF_OTEL_ENABLED")))
	return v == "1" || v == "true" || v == "yes"
}

// OTEL_endpoint devolve host:porta do collector OTLP/HTTP (default :4318).
func OTEL_endpoint() string {
	if v := strings.TrimSpace(os.Getenv("FCF_OTEL_ENDPOINT")); v != "" {
		// aceitar "host:4317" (gRPC) → converter para HTTP 4318 best-effort
		if strings.HasSuffix(v, ":4317") {
			return strings.TrimSuffix(v, ":4317") + ":4318"
		}
		return v
	}
	return "otel-collector:4318"
}

func newTraceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func newSpanID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// EmitSpan publica um span OTLP/JSON (best-effort; nunca bloqueia o caminho crítico).
func EmitSpan(ctx context.Context, name string, start time.Time) {
	if !OTEL_enabled() {
		return
	}
	now := time.Now()
	payload := map[string]any{
		"resourceSpans": []any{map[string]any{
			"resource": map[string]any{"attributes": []any{
				map[string]any{"key": "service.name", "value": map[string]any{"stringValue": "fcf-api"}},
			}},
			"scopeSpans": []any{map[string]any{
				"scope": map[string]any{"name": "fcf-api"},
				"spans": []any{map[string]any{
					"traceId":           newTraceID(),
					"spanId":            newSpanID(),
					"name":              name,
					"kind":              3,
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
	url := "http://" + OTEL_endpoint() + "/v1/traces"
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
