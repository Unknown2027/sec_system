package integrations

import (
	"context"
	"fmt"
	"net/smtp"
	"strings"
	"time"
)

// SendMailFunc permite mock em testes (default smtp.SendMail).
type SendMailFunc func(addr string, auth smtp.Auth, from string, to []string, msg []byte) error

func (d *Dispatcher) deliverEmail(ctx context.Context, c Connector, ev Event) Result {
	port := c.SMTPPort
	if port == 0 {
		port = 587
	}
	from := c.SMTPFrom
	if from == "" {
		from = "fcf@localhost"
	}
	var auth smtp.Auth
	if c.SMTPUser != "" {
		pass, _ := d.decrypt(c.SMTPPass)
		auth = smtp.PlainAuth("", c.SMTPUser, pass, c.SMTPHost)
	}
	subject := fmt.Sprintf("[FCF][%s] %s", severityName(ev.Severity), ev.Title)
	body := fmt.Sprintf("Tipo: %s\nCliente: %s\nIncidente: %s\nDetalhe: %s\n%s",
		ev.Type, ev.ClientID, ev.IncidentID, ev.Detail, ev.OccurredAt.Format(time.RFC3339))
	msg := []byte(fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\n\r\n%s",
		from, strings.Join(c.SMTPTo, ", "), subject, body))
	addr := fmt.Sprintf("%s:%d", c.SMTPHost, port)
	done := make(chan error, 1)
	send := d.SendMail
	if send == nil {
		send = func(a string, au smtp.Auth, f string, t []string, m []byte) error {
			return smtp.SendMail(a, au, f, t, m)
		}
	}
	go func() { done <- send(addr, auth, from, c.SMTPTo, msg) }()
	select {
	case err := <-done:
		if err != nil {
			return Result{Err: err}
		}
		return Result{HTTPStatus: 200}
	case <-ctx.Done():
		return Result{Err: ctx.Err()}
	}
}
