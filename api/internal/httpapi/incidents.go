package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/policy"
	"github.com/fcf/api/internal/store"
)

// Prompt 4: feed real de incidentes (GET/PATCH /incidents, GET /stream).
// RBAC: leitura = todos os papéis autenticados do tenant; PATCH triagem =
// soc_analyst|incident_responder|admin (audit obrigatório). Isolamento:
// client_id derivado do JWT; ?client_id= divergente => 403 (via wantTenant+tenant).

func (s *Server) incidentTenant(w http.ResponseWriter, r *http.Request, roles ...auth.Role) (auth.Identity, string, bool) {
	id, ok := s.need(w, r, roles...)
	if !ok {
		return id, "", false
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "incidents_cross_tenant", err)
		return id, "", false
	}
	return id, t, true
}

func allRoles() []auth.Role {
	return []auth.Role{auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder,
		auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin}
}

func parseIncidentFilter(r *http.Request) (store.IncidentFilter, error) {
	f := store.IncidentFilter{Limit: 50, Offset: 0}
	q := r.URL.Query()
	if v := strings.TrimSpace(q.Get("severity")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 2 {
			return f, fmt.Errorf("severity inválido (0|1|2)")
		}
		f.Severity = &n
	}
	f.Stage = strings.TrimSpace(q.Get("stage"))
	f.Status = strings.TrimSpace(q.Get("status"))
	if f.Status != "" && !store.ValidIncidentStatus[f.Status] {
		return f, fmt.Errorf("status inválido (open|investigating|contained|resolved|false_positive)")
	}
	if v := strings.TrimSpace(q.Get("since")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return f, fmt.Errorf("since inválido (epoch ms)")
		}
		f.SinceMs = n
	}
	if v := strings.TrimSpace(q.Get("until")); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return f, fmt.Errorf("until inválido (epoch ms)")
		}
		f.UntilMs = n
	}
	if v := strings.TrimSpace(q.Get("limit")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return f, fmt.Errorf("limit inválido")
		}
		if n > 200 {
			n = 200
		}
		f.Limit = n
	}
	if v := strings.TrimSpace(q.Get("offset")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return f, fmt.Errorf("offset inválido")
		}
		f.Offset = n
	}
	return f, nil
}

func (s *Server) handleListIncidents(w http.ResponseWriter, r *http.Request) {
	_, t, ok := s.incidentTenant(w, r, allRoles()...)
	if !ok {
		return
	}
	f, err := parseIncidentFilter(r)
	if err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	incs, total, err := s.st.Incidents(r.Context(), t, f)
	if err != nil {
		s.storeErr(w, "incidents", err)
		return
	}
	if incs == nil {
		incs = []*store.Incident{}
	}
	writeJSON(w, 200, map[string]any{
		"client_id": t, "incidents": incs, "total": total,
		"limit": f.Limit, "offset": f.Offset,
	})
}

func (s *Server) handleGetIncident(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.incidentTenant(w, r, allRoles()...)
	if !ok {
		return
	}
	inc, found, err := s.st.Incident(r.Context(), t, r.PathValue("id"))
	if err != nil {
		s.storeErr(w, "incident", err)
		return
	}
	if !found {
		errJSON(w, 404, "incidente não encontrado neste tenant")
		return
	}
	// Plano sugerido pelo Policy Engine (mesmas regras do /policy/evaluate):
	// factos derivados do incidente armazenado; sem execução — só sugestão.
	target := inc.Host
	if target == "" {
		target = inc.ID
	}
	canaryTouch := strings.Contains(strings.ToLower(inc.AttackStage+" "+strings.Join(inc.Stages, " ")), "canary")
	facts := policy.Facts{ClientID: t, Target: target, CanaryTouch: canaryTouch,
		MLScore: float64(inc.MLScore), Severity: inc.Severity}
	pos, err := s.st.Posture(r.Context(), t)
	if err != nil {
		s.storeErr(w, "posture", err)
		return
	}
	isProt, err := s.st.IsProtected(r.Context(), t, target)
	if err != nil {
		s.storeErr(w, "protected_assets", err)
		return
	}
	plan := policy.Evaluate([]policy.Rule{policy.DefaultRule()}, facts, pos.AutomationLevel, isProt)
	s.audit(r.Context(), id, "incident_detail", inc.ID)
	events := make([]map[string]any, 0, len(inc.EventIDs))
	for _, eid := range inc.EventIDs {
		events = append(events, map[string]any{"event_id": eid})
	}
	writeJSON(w, 200, map[string]any{
		"incident": inc, "events": events, "policy_plan": plan,
	})
}

// handlePatchIncidentStatus: triagem SOC. Exige audit_log ANTES da resposta
// (a escrita do audit é síncrona no store encadeado por hash).
func (s *Server) handlePatchIncidentStatus(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.incidentTenant(w, r, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	status := strings.TrimSpace(body.Status)
	if !store.ValidIncidentStatus[status] {
		errJSON(w, 400, "status inválido (open|investigating|contained|resolved|false_positive)")
		return
	}
	incID := r.PathValue("id")
	updated, found, err := s.st.UpdateIncidentStatus(r.Context(), t, incID, status)
	if err != nil {
		s.storeErr(w, "incident_status", err)
		return
	}
	if !found {
		errJSON(w, 404, "incidente não encontrado neste tenant")
		return
	}
	// Audit obrigatório e síncrono: sem registo não há resposta de sucesso.
	if _, err := s.st.Audit(r.Context(), id.Subject, t, "incident_status_update",
		fmt.Sprintf("incident=%s status=%s", incID, status)); err != nil {
		s.storeErr(w, "incident_status_audit", err)
		return
	}
	if s.cfg.Hub != nil {
		s.cfg.Hub.Publish(updated)
	}
	s.dispatchIncidentEvent(r.Context(), updated, "incident.updated")
	writeJSON(w, 200, map[string]any{"incident": updated})
}

// handleStream: SSE autenticado por tenant. Evento inicial = snapshot
// (incidentes mais recentes); depois cada alteração publicada pelo watcher
// ou pelo PATCH de triagem. Heartbeat a cada 15s para detetar drops.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	_, t, ok := s.incidentTenant(w, r, allRoles()...)
	if !ok {
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		errJSON(w, 500, "streaming não suportado neste servidor")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(200)
	// Snapshot inicial sob o formato SSE.
	if incs, _, err := s.st.Incidents(r.Context(), t, store.IncidentFilter{Limit: 50}); err == nil {
		for _, inc := range incs {
			b, _ := json.Marshal(inc)
			fmt.Fprintf(w, "event: incident\ndata: %s\n\n", b)
		}
	}
	flusher.Flush()
	if s.cfg.Hub == nil {
		// Sem hub (sem feed configurado): mantém a ligação com heartbeats.
		<-r.Context().Done()
		return
	}
	ch, unsub := s.cfg.Hub.Subscribe(t)
	defer unsub()
	hb := time.NewTicker(15 * time.Second)
	defer hb.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			fmt.Fprintf(w, "event: incident\ndata: %s\n\n", b)
			flusher.Flush()
		case <-hb.C:
			fmt.Fprint(w, ": heartbeat\n\n")
			flusher.Flush()
		}
	}
}
