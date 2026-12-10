// forwarder — encaminha eventos validados para o serviço Core via gRPC.
// Conecta ao serviço gRPC e chama HandleNormalizedEvent (rpc definido em core.proto).
package main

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
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	corepb "github.com/fcf/pipeline/kafka/internal/corepb"
)

// forwarder encapsula um cliente gRPC conectado ao serviço Core.
type forwarder struct {
	client corepb.CoreDecisionServiceClient
	conn   *grpc.ClientConn
	// Token Bearer (env FCF_AUTH_TOKEN); vazio = sem autenticação (dev).
	token string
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

// transportCredentials resolve as credenciais de transporte a partir do ambiente:
//   - FCF_CORE_INSECURE=1            → insecure.NewCredentials() (dev explícito apenas)
//   - FCF_GRPC_TLS_CA (alias FCF_CORE_TLS_CA) → TLS com CA do Core
//   - FCF_GRPC_TLS_CERT/KEY (alias FCF_CORE_TLS_CERT/KEY) → mTLS (certificado cliente)
//   - (nada definido)                → TLS com CAs do sistema (produção por defeito)
func transportCredentials() (credentials.TransportCredentials, error) {
	if BoolEnv("FCF_CORE_INSECURE", false) {
		log.Printf("aviso: transporte gRPC INSECURE (FCF_CORE_INSECURE=1) — apenas desenvolvimento")
		return insecure.NewCredentials(), nil
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile := envFirst("FCF_GRPC_TLS_CA", "FCF_CORE_TLS_CA"); caFile != "" {
		ca, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("ler FCF_CORE_TLS_CA (%s): %w", caFile, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("FCF_CORE_TLS_CA (%s): nenhum certificado PEM válido", caFile)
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

// newForwarder cria uma nova conexão com o serviço Core via grpc.NewClient.
// O endpoint deve usar o esquema dns:/// ou passthrough:/// quando aplicável
// (ex.: dns:///core:50051).
func newForwarder(endpoint string) (*forwarder, error) {
	creds, err := transportCredentials()
	if err != nil {
		return nil, fmt.Errorf("credenciais de transporte inválidas: %w", err)
	}
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(creds))
	if err != nil {
		return nil, fmt.Errorf("falha ao conectar ao core em %s: %w", endpoint, err)
	}
	// Health SEM poluir o audit-decision log: apenas conectividade.
	// (Nunca enviar um evento sintético "health-check" a HandleNormalizedEvent.)
	if err := waitReady(endpoint, conn); err != nil {
		log.Printf("aviso: core ainda não pronto (%v) — gRPC tentará reconectar", err)
	}
	token := strings.TrimSpace(os.Getenv("FCF_AUTH_TOKEN"))
	if token == "" {
		log.Printf("aviso: FCF_AUTH_TOKEN não definida: pedidos sem autenticação (apenas dev/local)")
	}
	return &forwarder{client: corepb.NewCoreDecisionServiceClient(conn), conn: conn, token: token}, nil
}

// waitReady confirma prontidão apenas pelo estado de conectividade gRPC
// (TCP/TLS subjacentes), sem enviar RPCs de aplicação — o Core não regista
// nada no audit-decision log por causa do arranque do pipeline.
func waitReady(_ string, conn *grpc.ClientConn) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	state := conn.GetState()
	if state == connectivity.Ready {
		return nil
	}
	if !conn.WaitForStateChange(ctx, state) {
		return fmt.Errorf("estado gRPC=%s após 3s", state)
	}
	return nil
}

// ctxWithAuth acrescenta o Bearer FCF_AUTH_TOKEN ao contexto de saída
// (vazio = sem autenticação, apenas dev/local). Todas as chamadas gRPC ao
// Core devem passar por aqui — o Core rejeita Unauthenticated o resto.
func (f *forwarder) ctxWithAuth(ctx context.Context) context.Context {
	if f.token == "" {
		return ctx
	}
	return metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+f.token)
}

// requestContainmentAction despacha uma ação de contenção autenticada.
func (f *forwarder) requestContainmentAction(ctx context.Context, in *corepb.ContainmentActionRequest) (*corepb.ActionPlanResult, error) {
	return f.client.RequestContainmentAction(f.ctxWithAuth(ctx), in)
}

// rollbackAction executa rollback autenticado de uma ação registada.
func (f *forwarder) rollbackAction(ctx context.Context, in *corepb.RollbackRequest) (*corepb.RollbackResult, error) {
	return f.client.RollbackAction(f.ctxWithAuth(ctx), in)
}

// forward encaminha um evento validado para o core, registra a decisão e retorna o resultado.
func (f *forwarder) forward(ctx context.Context, e *corepb.NormalizedEvent) (*corepb.Decision, error) {
	resp, err := f.client.HandleNormalizedEvent(f.ctxWithAuth(ctx), e)
	if err != nil {
		return nil, fmt.Errorf("erro ao encaminhar evento %s para core: %w", e.EventId, err)
	}
	return resp, nil
}

// close encerra a conexão gRPC.
func (f *forwarder) close() {
	if f.conn != nil {
		f.conn.Close()
	}
}

// newDefaultForwarder usa a variável de ambiente FCF_CORE_ENDPOINT ou o default.
func newDefaultForwarder() (*forwarder, error) {
	return newForwarder(CoreEndpoint())
}
