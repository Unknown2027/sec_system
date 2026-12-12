// Command fcf-api: Control Plane FCF (Passo 6). Segredos só via ambiente:
// FCF_JWT_SECRET, FCF_LEGAL_ED25519_SEED, FCF_DECISION_HMAC_KEY,
// FCF_DATABASE_URL (PostgreSQL; obrigatória com FCF_ENV=production),
// CORE_GRPC_ADDR (opcional), FCF_FORENSICS_DIR (JSONL do Core),
// FCF_FORENSICS_STORE (store Rust fcf-forensics, preferido), FCF_API_ADDR.
package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/fcf/api/internal/coreclient"
	"github.com/fcf/api/internal/feed"
	"github.com/fcf/api/internal/httpapi"
	"github.com/fcf/api/internal/observability"
)

func main() {
	// Prompt 11: `-healthcheck` para o healthcheck do Docker (distroless
	// sem shell): sai 0 se o servidor HTTP responde em FCF_API_ADDR.
	health := flag.Bool("healthcheck", false, "verifica /healthz e sai")
	flag.Parse()
	if *health {
		addr := os.Getenv("FCF_API_ADDR")
		if addr == "" {
			addr = ":8086"
		}
		host := addr
		if len(host) > 0 && host[0] == ':' {
			host = "127.0.0.1" + host
		}
		c := &http.Client{Timeout: 2 * time.Second}
		resp, err := c.Get("http://" + host + "/healthz")
		if err != nil {
			os.Exit(1)
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			os.Exit(0)
		}
		os.Exit(1)
	}

	// Prompt 11: /metrics em FCF_METRICS_ADDR (default :9090) + logs JSON.
	observability.StartMetricsServer()

	cfg := httpapi.ConfigFromEnv()
	addr := os.Getenv("CORE_GRPC_ADDR")
	if addr == "" {
		addr = os.Getenv("FCF_CORE_GRPC_ADDR")
	}
	core, conn, err := coreclient.Dial(addr, 5*time.Second)
	if err != nil {
		log.Fatalf("fcf-api: %v", err)
	}
	if conn != nil {
		defer conn.Close()
	}
	cfg.Core = core
	// Prompt 4: hub SSE do feed (criado antes de New para entrar na Config).
	hub := feed.NewHub()
	cfg.Hub = hub
	srv, err := httpapi.New(cfg)
	if err != nil {
		log.Fatalf("fcf-api: %v", err)
	}
	defer srv.Store().Close()
	// Prompt 5 (fecho): reconciliador periódico de TTL — expiração propaga
	// rollback ao Core sem depender de GET /actions/pending.
	cancelReconcile := srv.StartTTLReconciler(context.Background())
	defer cancelReconcile()
	// A ingestão só corre se houver paths configurados.
	if cfg.FeedCorrelatedPath != "" || cfg.FeedDecisionsPath != "" {
		// Carga inicial síncrona: path malformado = arranque recusado
		// (fail-closed) em vez de servir um feed parcial silencioso.
		if _, _, err := feed.Ingest(context.Background(), srv.Store(),
			cfg.FeedCorrelatedPath, cfg.FeedDecisionsPath); err != nil {
			log.Fatalf("fcf-api: ingestão inicial do feed: %v", err)
		}
		go feed.Watcher(context.Background(), srv.Store(), hub,
			cfg.FeedCorrelatedPath, cfg.FeedDecisionsPath, 2*time.Second,
			func(err error) {
				log.Printf("fcf-api: watcher do feed: %v (mantém último estado válido)", err)
			})
		log.Printf("fcf-api: feed de incidentes ativo (correlated=%q decisions=%q)",
			cfg.FeedCorrelatedPath, cfg.FeedDecisionsPath)
	}
	listen := os.Getenv("FCF_API_ADDR")
	if listen == "" {
		listen = ":8086"
	}
	log.Printf("fcf-api a escutar em %s (core=%q, forensics_dir=%q, forensics_store=%q)", listen, addr, cfg.ForensicsDir, cfg.ForensicsStoreDir)
	observability.Log("info", "fcf-api a escutar", map[string]any{"addr": listen, "core": addr})
	log.Fatal(http.ListenAndServe(listen, observability.MiddlewareHTTP(srv.Handler())))
}
