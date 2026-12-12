package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/integrations"
	"github.com/fcf/api/internal/store"
)

// Prompt 10: CRUD /api/v1/integrations (só admin), test, deliveries/DLQ.
// Segredos chegam em claro uma vez (secret/smtp_pass) e são guardados
// cifrados; respostas nunca expõem segredos (MaskedURL + has_secret).

type connectorIn struct {
	ClientID  string            `json:"client_id"`
	Name      string            `json:"name"`
	Kind      string            `json:"kind"`
	Enabled   *bool             `json:"enabled"`
	URL       string            `json:"url"`
	Format    string            `json:"format"`
	MinSev    int               `json:"min_severity"`
	Events    []string          `json:"events"`
	Headers   map[string]string `json:"headers"`
	Secret    string            `json:"secret"`
	SMTPHost  string            `json:"smtp_host"`
	SMTPPort  int               `json:"smtp_port"`
	SMTPFrom  string            `json:"smtp_from"`
	SMTPTo    []string          `json:"smtp_to"`
	SMTPUser  string            `json:"smtp_user"`
	SMTPPass  string            `json:"smtp_pass"`
	SyncLevel string            `json:"sync_level"`
}

func (s *Server) integrationsReady() bool { return s.integrations != nil }

func publicConnector(c *store.Connector) map[string]any {
	return map[string]any{
		"id": c.ID, "client_id": c.ClientID, "name": c.Name, "kind": c.Kind,
		"enabled": c.Enabled, "url": integrations.MaskURL(c.URL), "format": c.Format,
		"min_severity": c.MinSev, "events": c.Events, "headers": c.Headers,
		"has_secret": c.SecretEnc != "", "smtp_host": c.SMTPHost, "smtp_port": c.SMTPPort,
		"smtp_from": c.SMTPFrom, "smtp_to": c.SMTPTo, "smtp_user": c.SMTPUser,
		"has_smtp_pass": c.SMTPPass != "", "sync_level": c.SyncLevel,
		"created_at_ms": c.CreatedMs, "updated_at_ms": c.UpdatedMs,
	}
}

// tenantAdmin: admin do tenant (CRUD de integrações é admin-only).
func (s *Server) tenantAdmin(w http.ResponseWriter, r *http.Request) (auth.Identity, string, bool) {
	id, ok := s.need(w, r, auth.RoleAdmin)
	if !ok {
		return id, "", false
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "integrations_cross_tenant", err)
		return id, "", false
	}
	return id, t, true
}

func (s *Server) handleListIntegrations(w http.ResponseWriter, r *http.Request) {
	_, t, ok := s.tenantAdmin(w, r)
	if !ok {
		return
	}
	conns, err := s.st.Connectors(r.Context(), t)
	if err != nil {
		s.storeErr(w, "integrations", err)
		return
	}
	out := make([]map[string]any, 0, len(conns))
	for _, c := range conns {
		out = append(out, publicConnector(c))
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "integrations": out})
}

func (s *Server) buildConnector(ctx context.Context, id auth.Identity, t string, in connectorIn, existingID string) (*store.Connector, error) {
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	c := &store.Connector{ID: existingID, ClientID: t, Name: strings.TrimSpace(in.Name),
		Kind: in.Kind, Enabled: enabled, URL: strings.TrimSpace(in.URL), Format: in.Format,
		MinSev: in.MinSev, Events: in.Events, Headers: in.Headers, SMTPHost: in.SMTPHost,
		SMTPPort: in.SMTPPort, SMTPFrom: in.SMTPFrom, SMTPTo: in.SMTPTo, SMTPUser: in.SMTPUser,
		SyncLevel: in.SyncLevel}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if c.Kind != integrations.KindEmail {
		if err := integrations.ValidateURLFull(ctx, c.URL, s.ssrfOpts()); err != nil {
			return nil, fmt.Errorf("URL recusada: %w", err)
		}
	}
	// Segredos: cifra se vieram; preserva os existentes se omitidos em update.
	key := s.secretKey()
	if strings.TrimSpace(in.Secret) != "" {
		enc, err := integrations.EncryptSecret(key, in.Secret)
		if err != nil {
			return nil, err
		}
		c.SecretEnc = enc
	} else if existingID != "" {
		if old, found, _ := s.st.ConnectorByID(ctx, t, existingID); found {
			c.SecretEnc = old.SecretEnc
		}
	}
	if strings.TrimSpace(in.SMTPPass) != "" {
		enc, err := integrations.EncryptSecret(key, in.SMTPPass)
		if err != nil {
			return nil, err
		}
		c.SMTPPass = enc
	} else if existingID != "" {
		if old, found, _ := s.st.ConnectorByID(ctx, t, existingID); found {
			c.SMTPPass = old.SMTPPass
		}
	}
	return c, nil
}

func (s *Server) handleCreateIntegration(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.tenantAdmin(w, r)
	if !ok {
		return
	}
	var in connectorIn
	if err := decode(r, &in); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	if in.ClientID != "" && in.ClientID != t {
		s.forbid(r.Context(), w, id, "integrations_cross_tenant", fmt.Errorf("client_id divergente"))
		return
	}
	c, err := s.buildConnector(r.Context(), id, t, in, "")
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	c.ID = newID("int-")
	saved, err := s.st.PutConnector(r.Context(), c)
	if err != nil {
		s.storeErr(w, "integrations_create", err)
		return
	}
	s.audit(r.Context(), id, "integration_create", fmt.Sprintf("id=%s kind=%s name=%s", saved.ID, saved.Kind, saved.Name))
	writeJSON(w, 201, publicConnector(saved))
}

func (s *Server) handleUpdateIntegration(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.tenantAdmin(w, r)
	if !ok {
		return
	}
	cid := r.PathValue("id")
	var in connectorIn
	if err := decode(r, &in); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	if _, found, err := s.st.ConnectorByID(r.Context(), t, cid); err != nil {
		s.storeErr(w, "integration_get", err)
		return
	} else if !found {
		errJSON(w, 404, "integração não encontrada neste tenant")
		return
	}
	c, err := s.buildConnector(r.Context(), id, t, in, cid)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	saved, err := s.st.PutConnector(r.Context(), c)
	if err != nil {
		s.storeErr(w, "integrations_update", err)
		return
	}
	s.audit(r.Context(), id, "integration_update", "id="+cid+" kind="+saved.Kind)
	writeJSON(w, 200, publicConnector(saved))
}

func (s *Server) handleDeleteIntegration(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.tenantAdmin(w, r)
	if !ok {
		return
	}
	removed, err := s.st.DeleteConnector(r.Context(), t, r.PathValue("id"))
	if err != nil {
		s.storeErr(w, "integrations_delete", err)
		return
	}
	if !removed {
		errJSON(w, 404, "integração não encontrada neste tenant")
		return
	}
	s.audit(r.Context(), id, "integration_delete", "id="+r.PathValue("id"))
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// handleTestIntegration: botão "Testar conexão" — entrega evento de teste,
// regista Delivery e devolve status (nunca 500 por falha do destino).
func (s *Server) handleTestIntegration(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.tenantAdmin(w, r)
	if !ok {
		return
	}
	cid := r.PathValue("id")
	c, found, err := s.st.ConnectorByID(r.Context(), t, cid)
	if err != nil {
		s.storeErr(w, "integration_test_get", err)
		return
	}
	if !found {
		errJSON(w, 404, "integração não encontrada neste tenant")
		return
	}
	ev := integrations.Event{Type: "test", ClientID: t, Severity: c.MinSev,
		Title: "FCF — teste de conexão", Detail: "Evento de teste do conector " + c.Name,
		OccurredAt: time.Now()}
	d := s.dispatcher()
	res := d.Deliver(r.Context(), *c, ev)
	now := time.Now().UnixMilli()
	delivery := &store.Delivery{ID: newID("del-"), ClientID: t, ConnectorID: cid,
		EventType: "test", Status: "delivered", Attempts: 1, HTTPStatus: res.HTTPStatus,
		CreatedMs: now}
	status := "delivered"
	if res.Err != nil {
		delivery.Status = "failed"
		delivery.Error = res.Err.Error()
		delivery.NextRetryMs = now + 1000
		status = "failed"
	}
	saved, _ := s.st.PutDelivery(r.Context(), delivery)
	s.audit(r.Context(), id, "integration_test", fmt.Sprintf("id=%s status=%s http=%d err=%v", cid, status, res.HTTPStatus, res.Err))
	writeJSON(w, 200, map[string]any{"status": status, "connector_id": cid,
		"http_status": res.HTTPStatus, "error": delivery.Error, "delivery": saved})
}

// handleListDeliveries: histórico (filtro opcional ?connector_id=).
func (s *Server) handleListDeliveries(w http.ResponseWriter, r *http.Request) {
	_, t, ok := s.tenantAdmin(w, r)
	if !ok {
		return
	}
	limit := 100
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	ds, err := s.st.Deliveries(r.Context(), t, strings.TrimSpace(r.URL.Query().Get("connector_id")), limit)
	if err != nil {
		s.storeErr(w, "deliveries", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "deliveries": ds})
}

// handleDeadLetters: fila DLQ do tenant.
func (s *Server) handleDeadLetters(w http.ResponseWriter, r *http.Request) {
	_, t, ok := s.tenantAdmin(w, r)
	if !ok {
		return
	}
	ds, err := s.st.DeadLetters(r.Context(), t)
	if err != nil {
		s.storeErr(w, "dead_letters", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "dead_letters": ds})
}

// dispatchIncidentEvent: chamado na ingestão/status de incidentes (best-effort).
func (s *Server) dispatchIncidentEvent(ctx context.Context, inc *store.Incident, evType string) {
	if s.integrations == nil || inc == nil {
		return
	}
	ev := integrations.Event{Type: evType, ClientID: inc.ClientID, Severity: inc.Severity,
		Title: inc.Title, Detail: inc.Rationale, IncidentID: inc.ID, OccurredAt: time.Now(),
		Fields: map[string]any{"host": inc.Host, "source_ip": inc.SourceIP, "status": inc.Status}}
	_, _ = s.integrations.DispatchEvent(ctx, ev)
}

// dispatchAuditEvent: exporta entradas de auditoria para SIEM (best-effort).
func (s *Server) dispatchAuditEvent(ctx context.Context, e store.AuditEntry) {
	if s.integrations == nil {
		return
	}
	ev := integrations.Event{Type: "audit.entry", ClientID: e.ClientID, Severity: 0,
		Title: e.Action, Detail: e.Detail, Subject: e.Actor,
		OccurredAt: time.UnixMilli(e.TimestampMs),
		Fields:     map[string]any{"seq": e.Seq, "hash": e.Hash}}
	_, _ = s.integrations.DispatchEvent(ctx, ev)

}
// --- helpers de wiring (Prompt 10) ------------------------------------------

func (s *Server) secretKey() []byte { return s.cfg.IntegrationsKey }

func (s *Server) ssrfOpts() integrations.SSRFOptions {
	return integrations.SSRFOptions{AllowHTTP: s.cfg.IntegrationsAllowHTTP && s.cfg.IntegrationDispatcher != nil && s.cfg.IntegrationDispatcher.HTTP != nil}
}

func (s *Server) dispatcher() *integrations.Dispatcher {
	if s.cfg.IntegrationDispatcher != nil {
		return s.cfg.IntegrationDispatcher
	}
	return &integrations.Dispatcher{SecretKey: s.secretKey(), Opts: s.ssrfOpts()}
}

func (s *Server) newIntegrationService() *integrations.Service {
	return &integrations.Service{Store: s.st, Dispatch: s.dispatcher(), NewID: func(p string) string { return newID(p) }}
}
