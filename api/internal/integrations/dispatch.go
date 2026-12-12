package integrations

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// Dispatcher entrega eventos com cliente HTTP seguro (SSRF) e retries simples.
type Dispatcher struct {
	HTTP      *http.Client
	Opts      SSRFOptions
	SecretKey []byte // nil => env FCF_INTEGRATIONS_KEY
	SendMail  SendMailFunc
}

func (d *Dispatcher) decrypt(enc string) (string, error) {
	return DecryptSecret(d.SecretKey, enc)
}

func (d *Dispatcher) client() *http.Client {
	if d.HTTP != nil {
		return d.HTTP
	}
	opts := d.Opts
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DialContext:         opts.SafeDialContext,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConns:        10,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	_ = dialer
	timeout := opts.HTTPTimeout
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	maxRedir := opts.MaxRedirects
	if maxRedir == 0 {
		maxRedir = 3
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedir {
				return fmt.Errorf("demasiados redirects")
			}
			return ValidateURLFull(req.Context(), req.URL.String(), opts)
		},
	}
}

// Result é o outcome de uma tentativa.
type Result struct {
	HTTPStatus int
	Err        error
	Body       string
}

func (d *Dispatcher) postJSON(ctx context.Context, c Connector, payload []byte, headers map[string]string) Result {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL, bytes.NewReader(payload))
	if err != nil {
		return Result{Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := d.client().Do(req)
	if err != nil {
		return Result{Err: err}
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	res := Result{HTTPStatus: resp.StatusCode, Body: string(b)}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Err = fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
	}
	return res
}

// Deliver faz UMA tentativa ao conector (retries/DLQ são do serviço).
func (d *Dispatcher) Deliver(ctx context.Context, c Connector, ev Event) Result {
	switch c.Kind {
	case KindEmail:
		return d.deliverEmail(ctx, c, ev)
	case KindSyslog:
		return d.postJSON(ctx, c, []byte(FormatSyslogRFC5424(ev, "", "")+"\n"), nil)
	case KindCEF:
		return d.postJSON(ctx, c, []byte(FormatCEF(ev, "", "", "")+"\n"), map[string]string{"Content-Type": "text/plain"})
	case KindLEEF:
		return d.postJSON(ctx, c, []byte(FormatLEEF(ev, "", "", "")+"\n"), map[string]string{"Content-Type": "text/plain"})
	case KindWebhook:
		payload, _ := json.Marshal(ev)
		secret, err := d.decrypt(c.SecretEnc)
		hdrs := map[string]string{"X-FCF-Event": ev.Type, "X-FCF-Client-Id": c.ClientID}
		if err == nil && secret != "" {
			hdrs["X-FCF-Signature"] = "sha256=" + SignHMAC([]byte(secret), payload)
		}
		return d.postJSON(ctx, c, payload, hdrs)
	case KindSlack:
		payload, _ := json.Marshal(map[string]any{
			"text": fmt.Sprintf("[%s] %s — %s", severityName(ev.Severity), ev.Title, ev.Type),
			"blocks": []any{map[string]any{"type": "section", "text": map[string]any{
				"type": "mrkdwn", "text": fmt.Sprintf("*%s* (%s)\n%s", ev.Title, severityName(ev.Severity), ev.Detail),
			}}},
		})
		return d.postJSON(ctx, c, payload, nil)
	case KindTeams:
		payload, _ := json.Marshal(map[string]any{
			"@type": "MessageCard", "@context": "http://schema.org/extensions",
			"themeColor": "FF0000", "summary": ev.Title,
			"sections": []any{map[string]any{"facts": []any{
				map[string]any{"name": "Severidade", "value": severityName(ev.Severity)},
				map[string]any{"name": "Evento", "value": ev.Type},
			}, "text": ev.Detail}},
		})
		return d.postJSON(ctx, c, payload, nil)
	case KindPagerDuty:
		secret, _ := d.decrypt(c.SecretEnc)
		payload, _ := json.Marshal(map[string]any{
			"routing_key": secret, "event_action": "trigger",
			"payload": map[string]any{"summary": ev.Title, "source": "fcf", "severity": strings.ToLower(severityName(ev.Severity))},
		})
		return d.postJSON(ctx, c, payload, nil)
	default:
		return Result{Err: fmt.Errorf("kind não suportado %q", c.Kind)}
	}
}

