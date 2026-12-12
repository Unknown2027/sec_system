package httpapi

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
	corepb "github.com/fcf/api/internal/corepb"
	"github.com/fcf/api/internal/forensics"
	"github.com/fcf/api/internal/licensing"
	"github.com/fcf/api/internal/store"
)

// reportData agrega os dados do Relatório Executivo & Compliance.
type reportData struct {
	ClientID      string
	GeneratedAtMs int64
	Posture       string
	Edition       string
	Plan          *licensing.Plan
	Enforced      bool
	Incidents     struct {
		Total     int
		ByStatus  map[string]int
		BySev     map[string]int
		Contained int
		Resolved  int
		Open      int
		FalsePos  int
		MTTRMS    int64
		TopHosts  map[string]int
	}
	Agents struct {
		Total  int
		Active int
		Quota  int
		Hosts  []string
		Source string
	}
	Consents struct {
		Modules map[string]store.OptIn
		AllOff  bool
	}
	Chain struct {
		Valid   bool
		Checked int
		Detail  string
		Cases   int
	}
	Audit struct {
		Entries int
		LastMs  int64
	}
	Protected int
}

// buildReportData recolhe incidentes, agentes (Core), opt-ins, cadeia
// forense e auditoria do tenant. Falhas parciais são marcadas, nunca
// fabricadas.
func (s *Server) buildReportData(r *http.Request, t string) reportData {
	ctx := r.Context()
	var rep reportData
	rep.ClientID = t
	rep.GeneratedAtMs = time.Now().UnixMilli()
	if p, err := s.st.Posture(ctx, t); err == nil {
		rep.Posture = p.AutomationLevel
	}
	rep.Edition = licensing.EditionStandardB2B
	if tn, found, err := s.st.Tenant(ctx, t); err == nil && found && tn.Edition != "" {
		rep.Edition = licensing.NormalizeEdition(tn.Edition)
	}
	rep.Plan, rep.Enforced = s.resolvePlan(t)

	incs, _, err := s.st.Incidents(ctx, t, store.IncidentFilter{})
	rep.Incidents.ByStatus = map[string]int{}
	rep.Incidents.BySev = map[string]int{}
	rep.Incidents.TopHosts = map[string]int{}
	if err == nil {
		rep.Incidents.Total = len(incs)
		var mttrSum, mttrN int64
		for _, inc := range incs {
			rep.Incidents.ByStatus[inc.Status]++
			rep.Incidents.BySev[inc.SeverityLabel]++
			if inc.Host != "" {
				rep.Incidents.TopHosts[inc.Host]++
			}
			switch inc.Status {
			case "contained":
				rep.Incidents.Contained++
			case "resolved":
				rep.Incidents.Resolved++
			case "open":
				rep.Incidents.Open++
			case "false_positive":
				rep.Incidents.FalsePos++
			}
			if (inc.Status == "contained" || inc.Status == "resolved") &&
				inc.UpdatedAtMs > inc.CreatedAtMs && inc.CreatedAtMs > 0 {
				mttrSum += inc.UpdatedAtMs - inc.CreatedAtMs
				mttrN++
			}
		}
		if mttrN > 0 {
			rep.Incidents.MTTRMS = mttrSum / mttrN
		}
	}
	if rep.Plan != nil {
		rep.Agents.Quota = rep.Plan.MaxActiveAgents
	}
	rep.Agents.Source = "core indisponível"
	if s.cfg.Core != nil {
		lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		resp, err := s.cfg.Core.ListAgents(lctx, &corepb.ListAgentsRequest{ClientId: t})
		cancel()
		if err == nil && resp != nil {
			rep.Agents.Source = "core"
			rep.Agents.Total = len(resp.Agents)
			for _, a := range resp.Agents {
				st := strings.ToLower(a.GetStatus())
				if st == "active" || st == "online" || st == "registered" || st == "" {
					rep.Agents.Active++
				}
				rep.Agents.Hosts = append(rep.Agents.Hosts, a.GetAgentId())
			}
			sort.Strings(rep.Agents.Hosts)
		}
	}
	if opts, err := s.st.OptIns(ctx, t); err == nil {
		rep.Consents.Modules = opts
		rep.Consents.AllOff = true
		for _, o := range opts {
			if o.Enabled {
				rep.Consents.AllOff = false
			}
		}
	}
	src := s.forensicsSource()
	if ver, err := forensics.VerifyChainOfCustody(src, t); err == nil {
		rep.Chain.Valid = ver.Valid
		rep.Chain.Checked = ver.Checked
		rep.Chain.Detail = ver.Detail
	}
	if cases, err := forensics.ListCases(src, t); err == nil {
		rep.Chain.Cases = len(cases)
	}
	if entries, err := s.st.AuditLog(ctx, t); err == nil {
		rep.Audit.Entries = len(entries)
		if len(entries) > 0 {
			rep.Audit.LastMs = entries[len(entries)-1].TimestampMs
		}
	}
	if prot, err := s.st.ProtectedAssets(ctx, t); err == nil {
		rep.Protected = len(prot)
	}
	return rep
}

// handleExecutiveReport: GET /api/v1/reports/executive — JSON por omissão;
// ?format=html devolve documento standalone (dashboard imprime em PDF).
func (s *Server) handleExecutiveReport(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst, auth.RoleViewer, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(r.Context(), w, id, "report_cross_tenant", err)
		return
	}
	rep := s.buildReportData(r, t)
	s.audit(r.Context(), id, "executive_report", fmt.Sprintf("tenant=%s incidents=%d", t, rep.Incidents.Total))
	if strings.EqualFold(r.URL.Query().Get("format"), "html") {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=\"fcf-relatorio-%s.html\"", t))
		w.WriteHeader(200)
		_, _ = w.Write([]byte(renderReportHTML(rep)))
		return
	}
	writeJSON(w, 200, reportJSON(rep))
}

func reportJSON(rep reportData) map[string]any {
	m := map[string]any{
		"client_id":       rep.ClientID,
		"generated_at_ms": rep.GeneratedAtMs,
		"posture":         rep.Posture,
		"edition":         rep.Edition,
		"plan":            rep.Plan,
		"plan_enforced":   rep.Enforced,
		"incidents": map[string]any{
			"total": rep.Incidents.Total, "open": rep.Incidents.Open,
			"contained": rep.Incidents.Contained, "resolved": rep.Incidents.Resolved,
			"false_positive": rep.Incidents.FalsePos,
			"by_status":      rep.Incidents.ByStatus, "by_severity": rep.Incidents.BySev,
			"mttr_ms": rep.Incidents.MTTRMS, "top_hosts": rep.Incidents.TopHosts,
		},
		"agents": map[string]any{
			"total": rep.Agents.Total, "active": rep.Agents.Active,
			"quota": rep.Agents.Quota, "source": rep.Agents.Source, "hosts": rep.Agents.Hosts,
		},
		"consents": map[string]any{"modules": rep.Consents.Modules, "all_off": rep.Consents.AllOff},
		"custody_chain": map[string]any{
			"valid": rep.Chain.Valid, "checked": rep.Chain.Checked,
			"detail": rep.Chain.Detail, "cases": rep.Chain.Cases,
		},
		"audit":            map[string]any{"entries": rep.Audit.Entries, "last_ms": rep.Audit.LastMs},
		"protected_assets": rep.Protected,
	}
	return m
}

func esc(s string) string { return html.EscapeString(s) }

func renderReportHTML(rep reportData) string {
	planCode, mods := "—", "—"
	if rep.Plan != nil {
		planCode = rep.Plan.Code
		mods = strings.Join(rep.Plan.Modules, ", ")
	}
	chain := "não verificada"
	if rep.Chain.Valid {
		chain = fmt.Sprintf("íntegra (%d registos verificados)", rep.Chain.Checked)
	} else if rep.Chain.Checked > 0 {
		chain = "COMPROMETIDA — " + rep.Chain.Detail
	}
	mttr := "—"
	if rep.Incidents.MTTRMS > 0 {
		mttr = fmt.Sprintf("%dh %02dm", rep.Incidents.MTTRMS/3600000, (rep.Incidents.MTTRMS/60000)%60)
	}
	when := time.UnixMilli(rep.GeneratedAtMs).UTC().Format("2006-01-02 15:04 UTC")
	var b strings.Builder
	b.WriteString("<!doctype html><html lang=\"pt\"><head><meta charset=\"utf-8\">")
	b.WriteString("<title>FCF — Relatório Executivo &amp; Compliance</title>")
	b.WriteString("<style>body{font-family:system-ui,sans-serif;margin:2rem;color:#111}h1{font-size:1.4rem}h2{font-size:1.05rem;margin-top:1.5rem}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:.35rem .6rem;text-align:left}.ok{color:#067a2e}.warn{color:#b45309}.bad{color:#b91c1c}</style>")
	b.WriteString("</head><body>")
	b.WriteString(fmt.Sprintf("<h1>FCF — Relatório Executivo &amp; Compliance</h1><p>Cliente: <strong>%s</strong> · Gerado: %s · Edição: %s · Plano: %s (%s)</p>",
		esc(rep.ClientID), when, esc(rep.Edition), esc(planCode), esc(mods)))
	b.WriteString("<h2>Resumo de incidentes</h2><table>")
	fmt.Fprintf(&b, "<tr><td>Total</td><td>%d</td></tr>", rep.Incidents.Total)
	fmt.Fprintf(&b, "<tr><td>Contidos</td><td>%d</td></tr>", rep.Incidents.Contained)
	fmt.Fprintf(&b, "<tr><td>Resolvidos</td><td>%d</td></tr>", rep.Incidents.Resolved)
	fmt.Fprintf(&b, "<tr><td>Abertos</td><td>%d</td></tr>", rep.Incidents.Open)
	fmt.Fprintf(&b, "<tr><td>Falsos positivos</td><td>%d</td></tr>", rep.Incidents.FalsePos)
	fmt.Fprintf(&b, "<tr><td>MTTR (contidos/resolvidos)</td><td>%s</td></tr>", mttr)
	b.WriteString("</table>")
	b.WriteString("<h2>Cobertura de ativos</h2><table>")
	fmt.Fprintf(&b, "<tr><td>Agentes (%s)</td><td>%d ativos de %d (quota %d)</td></tr>",
		esc(rep.Agents.Source), rep.Agents.Active, rep.Agents.Total, rep.Agents.Quota)
	fmt.Fprintf(&b, "<tr><td>Ativos protegidos</td><td>%d</td></tr>", rep.Protected)
	fmt.Fprintf(&b, "<tr><td>Postura de automação</td><td>%s</td></tr>", esc(rep.Posture))
	b.WriteString("</table>")
	b.WriteString("<h2>Consentimentos (LGPD/GDPR — INV-1/INV-5)</h2><table>")
	keys := make([]string, 0, len(rep.Consents.Modules))
	for k := range rep.Consents.Modules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		o := rep.Consents.Modules[k]
		st := "desligado"
		if o.Enabled {
			st = "ATIVO (consentimento: " + o.ConsentRecordRef + ")"
		}
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td></tr>", esc(k), esc(st))
	}
	b.WriteString("</table>")
	b.WriteString("<h2>Cadeia de custódia &amp; auditoria</h2><table>")
	fmt.Fprintf(&b, "<tr><td>Integridade forense</td><td>%s</td></tr>", esc(chain))
	fmt.Fprintf(&b, "<tr><td>Casos selados</td><td>%d</td></tr>", rep.Chain.Cases)
	fmt.Fprintf(&b, "<tr><td>Entradas de auditoria (tenant)</td><td>%d</td></tr>", rep.Audit.Entries)
	b.WriteString("</table>")
	b.WriteString("<p style=\"margin-top:2rem;font-size:.8rem;color:#555\">Documento gerado pelo Control Plane FCF. " +
		"Edição standard_b2b não expõe a Camada 3 (contra-ofensiva externa) — ver SECURITY.md.</p>")
	b.WriteString("</body></html>")
	return b.String()
}
