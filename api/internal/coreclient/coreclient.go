// Package coreclient: comunicação segura com o fcf-core via gRPC
// (RequestContainmentAction / RollbackAction), com timeout. SemCore
// (addr vazio) => cliente que rejeita tudo (fail-closed, modo local/teste).
//
// Transporte/autenticação (espelha agent/src/sender.rs e
// pipeline/kafka/forwarder.go):
//   - Bearer FCF_AUTH_TOKEN enviado em todas as chamadas (metadata
//     authorization); sem token definido, aviso em log (dev/local).
//   - FCF_CORE_INSECURE=1 → insecure (dev explícito apenas).
//   - FCF_GRPC_TLS_CA (+aliases FCF_CORE_TLS_CA) → TLS com CA do Core.
//   - FCF_GRPC_TLS_CERT/KEY (+aliases) → mTLS.
//   - Nada definido → TLS com CAs do sistema (produção por defeito).
package coreclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	corepb "github.com/fcf/api/internal/corepb"
)

type Client interface {
	RequestContainmentAction(ctx context.Context, in *corepb.ContainmentActionRequest) (*corepb.ActionPlanResult, error)
	RollbackAction(ctx context.Context, in *corepb.RollbackRequest) (*corepb.RollbackResult, error)
}

type grpcClient struct {
	c     corepb.CoreDecisionServiceClient
	token string
}

func (g grpcClient) ctxWithAuth(ctx context.Context) context.Context {
	if g.token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+g.token)
}

func (g grpcClient) RequestContainmentAction(ctx context.Context, in *corepb.ContainmentActionRequest) (*corepb.ActionPlanResult, error) {
	return g.c.RequestContainmentAction(g.ctxWithAuth(ctx), in)
}
func (g grpcClient) RollbackAction(ctx context.Context, in *corepb.RollbackRequest) (*corepb.RollbackResult, error) {
	return g.c.RollbackAction(g.ctxWithAuth(ctx), in)
}

// Offline rejeita qualquer despacho (fail-closed quando o Core não está ligado).
type Offline struct{}

func (Offline) RequestContainmentAction(_ context.Context, _ *corepb.ContainmentActionRequest) (*corepb.ActionPlanResult, error) {
	return nil, fmt.Errorf("coreclient: fcf-core não configurado (CORE_GRPC_ADDR vazio) — fail-closed")
}
func (Offline) RollbackAction(_ context.Context, _ *corepb.RollbackRequest) (*corepb.RollbackResult, error) {
	return nil, fmt.Errorf("coreclient: fcf-core não configurado (CORE_GRPC_ADDR vazio) — fail-closed")
}

// envFirst devolve a primeira variável definida/não-vazia (aliases FCF_GRPC_TLS_*).
func envFirst(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

func boolEnv(key string, def bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return def
}

// transportCredentials resolve as credenciais de transporte a partir do ambiente
// (mesma precedência do pipeline/forwarder.go).
func transportCredentials() (credentials.TransportCredentials, error) {
	if boolEnv("FCF_CORE_INSECURE", false) {
		log.Printf("aviso: coreclient gRPC INSECURE (FCF_CORE_INSECURE=1) — apenas desenvolvimento")
		return insecure.NewCredentials(), nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile := envFirst("FCF_GRPC_TLS_CA", "FCF_CORE_TLS_CA"); caFile != "" {
		ca, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("ler FCF_GRPC_TLS_CA (%s): %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("FCF_GRPC_TLS_CA (%s): nenhum certificado PEM válido", caFile)
		}
		tlsCfg.RootCAs = pool
	}
	certFile := envFirst("FCF_GRPC_TLS_CERT", "FCF_CORE_TLS_CERT")
	keyFile := envFirst("FCF_GRPC_TLS_KEY", "FCF_CORE_TLS_KEY")
	if (certFile == "") != (keyFile == "") {
		return nil, fmt.Errorf("mTLS exige FCF_GRPC_TLS_CERT e FCF_GRPC_TLS_KEY em conjunto")
	}
	if certFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("carregar certificado cliente mTLS: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	return credentials.NewTLS(tlsCfg), nil
}

// Dial liga ao Core. addr vazio => Offline. Transporte/autenticação via
// ambiente (ver doc do pacote); falha de TLS é erro fatal (fail-closed,
// nunca cai para claro em silêncio).
func Dial(addr string, timeout time.Duration) (Client, *grpc.ClientConn, error) {
	if addr == "" {
		return Offline{}, nil, nil
	}
	creds, err := transportCredentials()
	if err != nil {
		return nil, nil, fmt.Errorf("coreclient: %w", err)
	}
	token := strings.TrimSpace(os.Getenv("FCF_AUTH_TOKEN"))
	if token == "" {
		log.Printf("aviso: FCF_AUTH_TOKEN não definida: pedidos gRPC sem autenticação (apenas dev/local)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	conn, err := grpc.DialContext(ctx, addr, grpc.WithTransportCredentials(creds), grpc.WithBlock())
	if err != nil {
		return nil, nil, fmt.Errorf("coreclient: ligar a %s: %w", addr, err)
	}
	return grpcClient{c: corepb.NewCoreDecisionServiceClient(conn), token: token}, conn, nil
}
