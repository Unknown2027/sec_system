// Package observability — Prompt 11: métricas Prometheus (texto),
// logs estruturados JSON e spans OTLP/HTTP best-effort, sem dependências
// externas (stdlib apenas). Enhances api/coreclient/pipeline/forensics.
package observability

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Metrics é o registo global de métricas do processo.
type Metrics struct {
	HTTPRequests  atomic.Int64
	HTTPDuration  *Histogram
	GRPCRequests  atomic.Int64
	GRPCErrors    atomic.Int64
	ActionsTotal  atomic.Int64
	Rollbacks     atomic.Int64
	SignatureErrs atomic.Int64
	startedAt     time.Time
}

var global = &Metrics{HTTPDuration: NewHistogram(), startedAt: time.Now()}

// Global devolve o registo de métricas do processo.
func Global() *Metrics { return global }

// Histogram é um histograma simples de latências (segundos).
type Histogram struct {
	mu      sync.Mutex
	buckets []float64
	counts  []int64
	sum     float64
	count   int64
}

// NewHistogram cria um histograma com buckets Prometheus clássicos.
func NewHistogram() *Histogram {
	buckets := []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	return &Histogram{buckets: buckets, counts: make([]int64, len(buckets))}
}

func (h *Histogram) Observe(sec float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.count++
	h.sum += sec
	for i, b := range h.buckets {
		if sec <= b {
			h.counts[i]++
		}
	}
}

func (h *Histogram) render(sb *strings.Builder, name, help string) {
	sb.WriteString("# HELP " + name + " " + help + "\n# TYPE " + name + " histogram\n")
	h.mu.Lock()
	defer h.mu.Unlock()
	cum := int64(0)
	for i, b := range h.buckets {
		cum += h.counts[i]
		fmt.Fprintf(sb, "%s_bucket{le=\"%v\"} %d\n", name, b, cum)
	}
	fmt.Fprintf(sb, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %v\n%s_count %d\n", name, h.count, name, h.sum, name, h.count)
}

// Handler expõe /metrics e /healthz (usar em mount separado ou no mux).
func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		var sb strings.Builder
		counters := []struct {
			name string
			v    int64
		}{
			{"fcf_api_http_requests_total", global.HTTPRequests.Load()},
			{"fcf_api_grpc_requests_total", global.GRPCRequests.Load()},
			{"fcf_api_grpc_errors_total", global.GRPCErrors.Load()},
			{"fcf_api_actions_total", global.ActionsTotal.Load()},
			{"fcf_api_rollbacks_total", global.Rollbacks.Load()},
			{"fcf_api_signature_errors_total", global.SignatureErrs.Load()},
		}
		for _, c := range counters {
			sb.WriteString("# TYPE " + c.name + " counter\n")
			fmt.Fprintf(&sb, "%s %d\n", c.name, c.v)
		}
		global.HTTPDuration.render(&sb, "fcf_api_http_request_duration_seconds", "Latência HTTP (s).")
		sb.WriteString("# TYPE fcf_api_process_start_time_seconds gauge\n")
		fmt.Fprintf(&sb, "fcf_api_process_start_time_seconds %d\n", global.startedAt.Unix())
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(sb.String()))
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	return mux
}

// StartMetricsServer arranca o servidor de métricas se FCF_METRICS_ADDR
// != "off" (default :9090). Best-effort: erro fatal de bind é logado.
func StartMetricsServer() {
	addr := strings.TrimSpace(os.Getenv("FCF_METRICS_ADDR"))
	if addr == "" {
		addr = ":9090"
	}
	if strings.EqualFold(addr, "off") || addr == "0" {
		return
	}
	srv := &http.Server{Addr: addr, Handler: Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			Log("error", "metrics server terminou", map[string]any{"error": err.Error()})
		}
	}()
}

// MiddlewareHTTP regista latência/contadores por pedido HTTP.
func MiddlewareHTTP(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		global.HTTPRequests.Add(1)
		defer func() {
			global.HTTPDuration.Observe(time.Since(start).Seconds())
			keys := []string{"method", "path"}
			_ = keys
			Log("info", "http_request", map[string]any{
				"method": r.Method, "path": r.URL.Path,
				"duration_ms": time.Since(start).Milliseconds(),
			})
		}()
		next.ServeHTTP(w, r)
	})
}

// ObserveGRPC regista uma chamada gRPC ao Core (latência + erro).
func (m *Metrics) ObserveGRPC(method string, d time.Duration, err error) {
	m.GRPCRequests.Add(1)
	if err != nil {
		m.GRPCErrors.Add(1)
	}
	_ = method
	EmitSpan(context.Background(), "api.grpc."+method, time.Now().Add(-d))
}

// Log emite uma linha JSON estruturada (ou texto se FCF_LOG_FORMAT=text).
func Log(level, msg string, fields map[string]any) {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("FCF_LOG_FORMAT")), "text") {
		parts := []string{level, msg}
		keys := make([]string, 0, len(fields))
		for k := range fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s=%v", k, fields[k]))
		}
		fmt.Fprintln(os.Stdout, strings.Join(parts, " "))
		return
	}
	rec := map[string]any{
		"ts":      time.Now().UTC().Format(time.RFC3339Nano),
		"level":   level,
		"service": "fcf-api",
		"msg":     msg,
	}
	for k, v := range fields {
		rec[k] = v
	}
	b, _ := json.Marshal(rec)
	fmt.Fprintln(os.Stdout, string(b))
}
