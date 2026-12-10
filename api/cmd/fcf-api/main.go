// Command fcf-api: Control Plane FCF (Passo 6). Segredos só via ambiente:
// FCF_JWT_SECRET, FCF_LEGAL_ED25519_SEED, FCF_DECISION_HMAC_KEY,
// CORE_GRPC_ADDR (opcional), FCF_FORENSICS_DIR (JSONL do Core),
// FCF_FORENSICS_STORE (store Rust fcf-forensics, preferido), FCF_API_ADDR.
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"github.com/fcf/api/internal/coreclient"
	"github.com/fcf/api/internal/httpapi"
)

func main() {
	cfg := httpapi.ConfigFromEnv()
	addr := os.Getenv("CORE_GRPC_ADDR")
	core, conn, err := coreclient.Dial(addr, 5*time.Second)
	if err != nil {
		log.Fatalf("fcf-api: %v", err)
	}
	if conn != nil {
		defer conn.Close()
	}
	cfg.Core = core
	srv := httpapi.New(cfg)
	listen := os.Getenv("FCF_API_ADDR")
	if listen == "" {
		listen = ":8086"
	}
	log.Printf("fcf-api a escutar em %s (core=%q, forensics_dir=%q, forensics_store=%q)", listen, addr, cfg.ForensicsDir, cfg.ForensicsStoreDir)
	log.Fatal(http.ListenAndServe(listen, srv.Handler()))
}
