// forwarder — encaminha eventos validados para o serviço Core via gRPC.
// Conecta ao serviço gRPC e chama HandleNormalizedEvent (rpc definido em core.proto).
package main

import (
	"context"
	"fmt"
	"log"

	"google.golang.org/grpc"

	corepb "github.com/fcf/pipeline/kafka/internal/corepb"
)

// forwarder encapsula um cliente gRPC conectado ao serviço Core.
type forwarder struct {
	client corepb.CoreDecisionServiceClient
	conn   *grpc.ClientConn
}

// newForwarder cria uma nova conexão com o serviço Core.
func newForwarder(endpoint string) (*forwarder, error) {
	opts := []grpc.DialOption{grpc.WithInsecure()}
	conn, err := grpc.Dial(endpoint, opts...)
	if err != nil {
		return nil, fmt.Errorf("falha ao conectar ao core em %s: %w", endpoint, err)
	}

	client := corepb.NewCoreDecisionServiceClient(conn)

	// Teste rápido de conexão (health check).
	ctx := context.Background()
	_, err = client.HandleNormalizedEvent(ctx, &corepb.NormalizedEvent{
		EventId:   "health-check",
		ClientId:  "health-check",
		Kind:      "health-check",
		Source:    "health-check",
		Severity:  0,
		Payload:   `{"health":"ok"}`,
		Attributes: map[string]string{},
	})
	if err != nil {
		// Pode falhar se não houver dados, mas conexão TCP está ok.
		log.Printf("aviso: health check RPC falhou (serviço pode estar em modo dry-run): %v", err)
	}

	return &forwarder{client: client, conn: conn}, nil
}

// forward encaminha um evento validado para o core, registra a decisão e retorna o resultado.
func (f *forwarder) forward(ctx context.Context, e corepb.NormalizedEvent) (*corepb.Decision, error) {
	resp, err := f.client.HandleNormalizedEvent(ctx, &e)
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