package httpapi

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fcf/api/internal/auth"
)

func TestPrompt4IncidentIsolationAndPatchRBAC(t *testing.T) {
	e := newEnv(t)
	seedIncidents(t, e)
	socB := e.token(t, "soc-b", "tenant-b", auth.RoleSOCAnalyst, false)

	// tenant-b vê apenas o seu incidente (mesmo ID, outro tenant).
	code, out := e.do(t, "GET", "/api/v1/incidents", socB, nil)
	incs, _ := out["incidents"].([]any)
	if code != 200 || len(incs) != 1 || incs[0].(map[string]any)["title"] != "Segredo B" {
		t.Fatalf("isolamento list: %d %+v", code, out)
	}
	// Cross-tenant explícito => 403.
	socA := e.token(t, "soc-a", "tenant-a", auth.RoleSOCAnalyst, false)
	code, _ = e.do(t, "GET", "/api/v1/incidents?client_id=tenant-b", socA, nil)
	if code != 403 {
		t.Fatalf("cross-tenant deve ser 403: %d", code)
	}
	// PATCH por viewer => 403 (RBAC).
	viewer := e.token(t, "v1", "tenant-a", auth.RoleViewer, false)
	code, _ = e.do(t, "PATCH", "/api/v1/incidents/inc-crit/status", viewer, map[string]any{"status": "investigating"})
	if code != 403 {
		t.Fatalf("PATCH viewer deve ser 403: %d", code)
	}
	// PATCH válido => 200 + audit_log com incident_status_update.
	code, out = e.do(t, "PATCH", "/api/v1/incidents/inc-crit/status", socA, map[string]any{"status": "investigating"})
	if code != 200 {
		t.Fatalf("PATCH soc: %d %v", code, out)
	}
	inc, _ := out["incident"].(map[string]any)
	if inc["status"] != "investigating" {
		t.Fatalf("status não atualizado: %+v", inc)
	}
	auditHas(t, e, "tenant-a", "incident_status_update", "inc-crit")
	// soc-b muda o SEU inc-crit; o do tenant-a fica intacto.
	code, _ = e.do(t, "PATCH", "/api/v1/incidents/inc-crit/status", socB, map[string]any{"status": "resolved"})
	if code != 200 {
		t.Fatalf("PATCH próprio tenant: %d", code)
	}
	other, found, _ := e.srv.Store().Incident(context.Background(), "tenant-a", "inc-crit")
	if !found || other.Status != "investigating" {
		t.Fatalf("PATCH cross-tenant afetou o tenant-a: %+v", other)
	}
	// Status inválido => 400; id inexistente => 404.
	code, _ = e.do(t, "PATCH", "/api/v1/incidents/inc-crit/status", socA, map[string]any{"status": "banana"})
	if code != 400 {
		t.Fatalf("status inválido deve ser 400: %d", code)
	}
	code, _ = e.do(t, "PATCH", "/api/v1/incidents/nao-existe/status", socA, map[string]any{"status": "open"})
	if code != 404 {
		t.Fatalf("id inexistente deve ser 404: %d", code)
	}
}

func TestPrompt4StreamSnapshot(t *testing.T) {
	e := newEnv(t)
	seedIncidents(t, e)
	soc := e.token(t, "soc1", "tenant-a", auth.RoleSOCAnalyst, false)
	req := httptest.NewRequest("GET", "/api/v1/stream", nil)
	req.Header.Set("Authorization", "Bearer "+soc)
	ctx, cancel := context.WithTimeout(req.Context(), 300*time.Millisecond)
	defer cancel()
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		e.srv.Handler().ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stream não terminou após o cancelamento do contexto")
	}
	body := rec.Body.String()
	if !strings.Contains(body, "event: incident") || !strings.Contains(body, "inc-crit") {
		n := len(body)
		if n > 400 {
			n = 400
		}
		t.Fatalf("snapshot SSE incompleto: %q", body[:n])
	}
	if strings.Contains(body, "Segredo B") {
		t.Fatal("stream vazou incidente de outro tenant")
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type errado: %q", ct)
	}
	// Sem autenticação => 401.
	code, _ := e.do(t, "GET", "/api/v1/stream", "", nil)
	if code != 401 {
		t.Fatalf("stream sem token deve ser 401: %d", code)
	}
}
