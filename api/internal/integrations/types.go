// Package integrations implementa conectores SIEM/SOAR por tenant
// (Prompt 10): tipos, validação SSRF, formatação CEF/LEEF/syslog e despacho.
package integrations

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)


// MatchesEvent: filtro por severidade mínima + tipos de evento.
func (c *Connector) MatchesEvent(ev Event) bool {
	if !c.Enabled || ev.Severity < c.MinSev {
		return false
	}
	if len(c.Events) == 0 {
		return ev.Type != ""
	}
	for _, e := range c.Events {
		if strings.EqualFold(e, ev.Type) {
			return true
		}
	}
	return false
}

// SignHMAC calcula HMAC-SHA256 hex do payload.
func SignHMAC(secret, payload []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyHMAC confirma a assinatura em tempo constante.
func VerifyHMAC(secret, payload []byte, signatureHex string) bool {
	want, err := hex.DecodeString(strings.TrimSpace(signatureHex))
	if err != nil {
		return false
	}
	got := hmac.New(sha256.New, secret)
	got.Write(payload)
	return hmac.Equal(want, got.Sum(nil))
}


const (
	KindSyslog    = "syslog"
	KindCEF       = "cef"
	KindLEEF      = "leef"
	KindWebhook   = "webhook"
	KindSlack     = "slack"
	KindTeams     = "teams"
	KindPagerDuty = "pagerduty"
	KindEmail     = "email"
)

const (
	WireSyslog = "syslog"
	WireCEF    = "cef"
	WireLEEF   = "leef"
)

var validKinds = map[string]bool{
	KindSyslog: true, KindCEF: true, KindLEEF: true, KindWebhook: true,
	KindSlack: true, KindTeams: true, KindPagerDuty: true, KindEmail: true,
}

var validFormats = map[string]bool{
	WireSyslog: true, WireCEF: true, WireLEEF: true,
}

// Connector é um destino tenant-scoped. Segredos só cifrados (SecretEnc/SMTPPassEnc).
type Connector struct {
	ID        string            `json:"id"`
	ClientID  string            `json:"client_id"`
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	Enabled   bool              `json:"enabled"`
	URL       string            `json:"url,omitempty"`
	Format    string            `json:"format,omitempty"`
	MinSev    int               `json:"min_severity"`
	Events    []string          `json:"events,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	SecretEnc string            `json:"-"`
	SMTPHost  string            `json:"smtp_host,omitempty"`
	SMTPPort  int               `json:"smtp_port,omitempty"`
	SMTPFrom  string            `json:"smtp_from,omitempty"`
	SMTPTo    []string          `json:"smtp_to,omitempty"`
	SMTPUser  string            `json:"smtp_user,omitempty"`
	SMTPPass  string            `json:"-"`
	SyncLevel string            `json:"sync_level,omitempty"`
	CreatedMs int64             `json:"created_at_ms"`
	UpdatedMs int64             `json:"updated_at_ms"`
}

// Event é o envelope normalizado despachado para os conectores.
type Event struct {
	Type       string         `json:"type"`
	ClientID   string         `json:"client_id"`
	Subject    string         `json:"subject,omitempty"`
	Severity   int            `json:"severity"`
	Title      string         `json:"title,omitempty"`
	Detail     string         `json:"detail,omitempty"`
	IncidentID string         `json:"incident_id,omitempty"`
	OccurredAt time.Time      `json:"occurred_at"`
	Fields     map[string]any `json:"fields,omitempty"`
}

// Delivery regista cada tentativa (histórico + Dead Letter Queue).
type Delivery struct {
	ID          string `json:"id"`
	ClientID    string `json:"client_id"`
	ConnectorID string `json:"connector_id"`
	EventType   string `json:"event_type"`
	Status      string `json:"status"` // queued|delivered|failed|dead_letter
	Attempts    int    `json:"attempts"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	Error       string `json:"error,omitempty"`
	NextRetryMs int64  `json:"next_retry_ms,omitempty"`
	CreatedMs   int64  `json:"created_at_ms"`
	UpdatedMs   int64  `json:"updated_at_ms"`
}


// Validate verifica campos obrigatórios/coerência (sem rede).
func (c *Connector) Validate() error {
	if strings.TrimSpace(c.ClientID) == "" {
		return fmt.Errorf("client_id obrigatório")
	}
	if strings.TrimSpace(c.Name) == "" {
		return fmt.Errorf("name obrigatório")
	}
	kind := strings.ToLower(strings.TrimSpace(c.Kind))
	if !validKinds[kind] {
		return fmt.Errorf("kind inválido %q (syslog|cef|leef|webhook|slack|teams|pagerduty|email)", c.Kind)
	}
	c.Kind = kind
	if c.Format != "" {
		c.Format = strings.ToLower(strings.TrimSpace(c.Format))
		if !validFormats[c.Format] {
			return fmt.Errorf("format inválido %q (syslog|cef|leef)", c.Format)
		}
	}
	if c.MinSev < 0 || c.MinSev > 2 {
		return fmt.Errorf("min_severity inválido %d (0|1|2)", c.MinSev)
	}
	if kind == KindEmail {
		if strings.TrimSpace(c.SMTPHost) == "" || len(c.SMTPTo) == 0 {
			return fmt.Errorf("email requer smtp_host e smtp_to")
		}
	} else if strings.TrimSpace(c.URL) == "" {
		return fmt.Errorf("url obrigatória para kind %s", kind)
	}
	if c.Format == "" {
		switch kind {
		case KindSyslog:
			c.Format = WireSyslog
		case KindLEEF:
			c.Format = WireLEEF
		case KindCEF:
			c.Format = WireCEF
		}
	}
	return nil
}
