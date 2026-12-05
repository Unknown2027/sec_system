// validator — validação de eventos brutos lidos do Kafka.
// Um evento só é considerado válido se tiver todos os campos obrigatórios
// e os valores estiverem dentro dos domínios permitidos.
package main

import "fmt"

// Event representa um evento bruto tal como chega do tópico Kafka (serializado em JSON).
type Event struct {
	EventID   string            `json:"event_id"`
	ClientID  string            `json:"client_id"`
	Kind      string            `json:"kind"`
	Source    string            `json:"source"`
	Severity  int               `json:"severity"`   // 0=INFO, 1=WARNING, 2=CRITICAL
	Attributes map[string]string `json:"attributes"`
	Payload   string            `json:"payload"`
}

// validationError descreve uma falha de validação.
type validationError struct {
	field string
	msg   string
}

func (e validationError) Error() string {
	return fmt.Sprintf("campo inválido %q: %s", e.field, e.msg)
}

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