// validator — validação de eventos brutos lidos do Kafka.
// Um evento só é considerado válido se tiver todos os campos obrigatórios
// e os valores estiverem dentro dos domínios permitidos.
package main

import "fmt"

// Event representa um evento bruto tal como chega do tópico Kafka (serializado em JSON).
// Espelha fcf.core.v1.NormalizedEvent (core/proto/core.proto).
type Event struct {
	EventID            string            `json:"event_id"`
	ClientID           string            `json:"client_id"`
	Kind               string            `json:"kind"`
	Source             string            `json:"source"`
	Severity           int               `json:"severity"` // 0=INFO, 1=WARNING, 2=CRITICAL
	Attributes         map[string]string `json:"attributes"`
	Payload            string            `json:"payload"`
	SrcIP              string            `json:"src_ip,omitempty"`
	SrcPort            uint32            `json:"src_port,omitempty"`
	DstIP              string            `json:"dst_ip,omitempty"`
	DstPort            uint32            `json:"dst_port,omitempty"`
	Protocol           string            `json:"protocol,omitempty"`
	TimestampUtcMs     int64             `json:"timestamp_utc_ms,omitempty"`
	CanaryID           string            `json:"canary_id,omitempty"`
	MacAddress         string            `json:"mac_address,omitempty"`
	EvidenceHashSha256 string            `json:"evidence_hash_sha256,omitempty"`
}

// HostKey devolve a chave de correlação por entidade: src_ip (atacante/host),
// caindo para dst_ip e depois para o atributo host/hostname.
func (e Event) HostKey() string {
	if e.SrcIP != "" {
		return e.SrcIP
	}
	if e.DstIP != "" {
		return e.DstIP
	}
	if e.Attributes != nil {
		if h := e.Attributes["host"]; h != "" {
			return h
		}
		if h := e.Attributes["hostname"]; h != "" {
			return h
		}
	}
	return ""
}

// validationError descreve uma falha de validação.
type validationError struct {
	field string
	msg   string
}

func (e validationError) Error() string {
	return fmt.Sprintf("campo inválido %q: %s", e.field, e.msg)
}

// AllowedKinds é a allowlist explícita de tipos de evento (`kind`) aceites pelo
// pipeline. Tipos fora desta lista são rejeitados ANTES de chegarem ao Core
// (INV-2: não poluem o audit-decision log). Manter em sincronia com os
// produtores: agent (sensors.rs), core (proto/core.proto) e grpc_server.rs.
var AllowedKinds = map[string]bool{
	// Emitidos pelo agente Rust (agent/src/sensors.rs)
	"endpoint_heartbeat":    true,
	"process_anomaly":       true,
	"network_traffic":       true,
	"file_change":           true,
	"ueba_behavioral_event": true,
	// Referenciados pelo contrato proto / gate do Core
	"ueba_signal":   true,
	"dlp_violation": true,
	"anomaly":       true,
	// Camada 2 — Cyber Deception (agent/src/deception.rs, Passo 3)
	"canary_hit": true,
}

// IsAllowedKind verifica se kind está na allowlist.
func IsAllowedKind(kind string) bool { return AllowedKinds[kind] }

// Validate verifica a integridade do evento.
// Erros:
//   - campos obrigatórios vazios (event_id, client_id, kind, source, payload)
//   - severity fora do domínio [0,2]
//   - kind não permitido
//   - attributes com chaves/valores vazios
func Validate(e Event) error {
	if e.EventID == "" {
		return validationError{"event_id", "não pode estar vazio"}
	}
	if e.ClientID == "" {
		return validationError{"client_id", "não pode estar vazio"}
	}
	if e.Kind == "" {
		return validationError{"kind", "não pode estar vazio"}
	}
	if !IsAllowedKind(e.Kind) {
		return validationError{"kind", fmt.Sprintf("tipo desconhecido %q (fora da allowlist)", e.Kind)}
	}
	if e.Source == "" {
		return validationError{"source", "não pode estar vazio"}
	}
	if e.Payload == "" {
		return validationError{"payload", "não pode estar vazio"}
	}
	if e.Severity < 0 || e.Severity > 2 {
		return validationError{"severity", "deve estar entre 0 (INFO) e 2 (CRITICAL)"}
	}
	for k, v := range e.Attributes {
		if k == "" {
			return validationError{"attributes", "chave não pode estar vazia"}
		}
		if v == "" {
			return validationError{"attributes", fmt.Sprintf("valor da chave %q não pode estar vazio", k)}
		}
	}
	return nil
}

// SeverityLabel converte o valor numérico para string legível.
func SeverityLabel(s int) string {
	switch s {
	case 0:
		return "INFO"
	case 1:
		return "WARNING"
	case 2:
		return "CRITICAL"
	default:
		return "UNKNOWN"
	}
}
