// observability — Prompt 11: métricas Prometheus (exposição de texto),
// logs estruturados JSON e spans OTLP/HTTP best-effort (std-lib apenas).
//
// Env: FCF_METRICS_ADDR (default :9090; "off" desliga), FCF_LOG_FORMAT
// ("json" default | "text"), FCF_OTEL_ENABLED ("true" liga OTLP/HTTP),
// FCF_OTEL_ENDPOINT (host:porta; default otel-collector:4318).
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	metricEventsReceived  atomic.Int64
	metricEventsInvalid   atomic.Int64
	metricEventsForwarded atomic.Int64
	metricForwardErrors   atomic.Int64
	metricPublishErrors   atomic.Int64
	metricLastEventMs     atomic.Int64

	histogramMu sync.Mutex
	histForward = newHistogram()
	histPublish = newHistogram()
	histProcess = newHistogram()

	lagMu      sync.Mutex
	lagByTopic = map[string]int64{}
	startedAt  = time.Now()
)

type histogram struct {
	buckets []float64
	counts  []int64
	sum     float64
	count   int64
}

func newHistogram() *histogram {
	return &histogram{buckets: []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}}
}

func (h *histogram) observe(sec float64) {
	histogramMu.Lock()
	defer histogramMu.Unlock()
	h.count++
	h.sum += sec
	for i, b := range h.buckets {
		if sec <= b {
			h.counts[i]++
		}
	}
}

func (h *histogram) render(sb *strings.Builder, name, help string) {
	sb.WriteString("# HELP " + name + " " + help + "\n# TYPE " + name + " histogram\n")
	cum := int64(0)
	for i, b := range h.buckets {
		cum += h.counts[i]
		fmt.Fprintf(sb, "%s_bucket{le=\"%v\"} %d\n", name, b, cum)
	}
	fmt.Fprintf(sb, "%s_bucket{le=\"+Inf\"} %d\n%s_sum %v\n%s_count %d\n", name, h.count, name, h.sum, name, h.count)
}

// setLag regista a idade (ms) da mensagem mais antiga por tópico (gauge).
func setLag(topic string, lagMs int64) {
	lagMu.Lock()
	defer lagMu.Unlock()
	lagByTopic[topic] = lagMs
}

func metricsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		var sb strings.Builder
		counters := []struct {
			name string
			v    int64
		}{
			{"fcf_pipeline_events_received_total", metricEventsReceived.Load()},
			{"fcf_pipeline_events_invalid_total", metricEventsInvalid.Load()},
			{"fcf_pipeline_events_forwarded_total", metricEventsForwarded.Load()},
			{"fcf_pipeline_forward_errors_total", metricForwardErrors.Load()},
			{"fcf_pipeline_publish_errors_total", metricPublishErrors.Load()},
		}
		for _, c := range counters {
			sb.WriteString("# TYPE " + c.name + " counter\n")
			fmt.Fprintf(&sb, "%s %d\n", c.name, c.v)
		}
		histogramMu.Lock()
		histForward.render(&sb, "fcf_pipeline_forward_latency_seconds", "Latência gRPC para o Core (s).")
		histPublish.render(&sb, "fcf_pipeline_publish_latency_seconds", "Latência de publicação Kafka (s).")
		histProcess.render(&sb, "fcf_pipeline_process_latency_seconds", "Latência total de processamento por evento (s).")
		histogramMu.Unlock()
		lagMu.Lock()
		topics := make([]string, 0, len(lagByTopic))
		for t := range lagByTopic {
			topics = append(topics, t)
		}
		sort.Strings(topics)
		sb.WriteString("# TYPE fcf_pipeline_kafka_lag_seconds gauge\n")
		for _, t := range topics {
			fmt.Fprintf(&sb, "fcf_pipeline_kafka_lag_seconds{topic=%q} %v\n", t, float64(lagByTopic[t])/1000)
		}
		lagMu.Unlock()
		sb.WriteString("# TYPE fcf_pipeline_process_start_time_seconds gauge\n")
		fmt.Fprintf(&sb, "fcf_pipeline_process_start_time_seconds %d\n", startedAt.Unix())
		sb.WriteString("# TYPE fcf_pipeline_last_event_timestamp_ms gauge\n")
		fmt.Fprintf(&sb, "fcf_pipeline_last_event_timestamp_ms %d\n", metricLastEventMs.Load())
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte(sb.String()))
	})
}

// startMetricsServer arranca /metrics + /healthz se FCF_METRICS_ADDR != "off".
func startMetricsServer() {
	addr := strings.TrimSpace(os.Getenv("FCF_METRICS_ADDR"))
	if addr == "" {
		addr = ":9090"
	}
	if strings.EqualFold(addr, "off") || addr == "0" {
		return
	}
	mux := http.NewServeMux()
	mux.Handle("/metrics", metricsHandler())
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) })
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logJSONLine("error", "metrics server terminou", map[string]any{"error": err.Error()})
		}
	}()
	logJSONLine("info", "servidor /metrics ativo", map[string]any{"addr": addr})
}

// logJSONLine emite um registo JSON (ou texto se FCF_LOG_FORMAT != json).
func logJSONLine(level, msg string, fields map[string]any) {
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
		log.Print(strings.Join(parts, " "))
		return
	}
	rec := map[string]any{
		"ts":      time.Now().UTC().Format(time.RFC3339Nano),
		"level":   level,
		"service": "fcf-pipeline",
		"msg":     msg,
	}
	for k, v := range fields {
		rec[k] = v
	}
	b, err := json.Marshal(rec)
	if err != nil {
		log.Print(msg)
		return
	}
	log.Print(string(b))
}
