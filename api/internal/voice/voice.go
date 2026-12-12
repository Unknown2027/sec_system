// Package voice: assistente de voz SOC (Prompt 13).
//
// Barreira de execução: este pacote NUNCA despacha ações, kill-switch,
// tokens legais nem confirmações 4-olhos. Interpreta intenções
// determinísticas a partir da transcrição e devolve, no máximo:
//
//   - dados de leitura (resumos/intenções de consulta, RBAC do chamador);
//   - navegação entre ecrãs;
//   - um `draft` para pré-preencher a UI com requires_manual_confirmation.
//
// INV-1: o endpoint só responde se o assistente estiver ativo para o
// tenant (flag global + opt-in por tenant); caso contrário 403 fail-closed.
package voice

import (
	"context"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/coreclient"
	corepb "github.com/fcf/api/internal/corepb"
	"github.com/fcf/api/internal/forensics"
	"github.com/fcf/api/internal/store"
)

// Deps são as dependências de leitura do handler (nada de escrita exceto
// o registo de auditoria, feito pelo chamador).
type Deps struct {
	Store store.Store
	Core  coreclient.Client
	// ForensicsDir/StoreDir resolvem casos forenses (verify_chain).
	ForensicsDir      string
	ForensicsStoreDir string
}

// Response é o contrato JSON de POST /api/v1/assistant/voice-command.
type Response struct {
	Intent                     string         `json:"intent"`
	SpeechText                 string         `json:"speech_text"`
	NavigateTo                 string         `json:"navigate_to,omitempty"`
	Draft                      map[string]any `json:"draft,omitempty"`
	RequiresManualConfirmation bool           `json:"requires_manual_confirmation,omitempty"`
	Data                       map[string]any `json:"data,omitempty"`
}

// HandleVoiceCommand interpreta a transcrição e executa apenas leituras.
// `id` é a identidade já autenticada (tenant derivado do JWT).
func HandleVoiceCommand(ctx context.Context, d Deps, id auth.Identity, transcript string) Response {
	text := strings.TrimSpace(transcript)
	lower := strings.ToLower(text)
	if text == "" {
		return Response{Intent: "unknown", SpeechText: "Não ouvi nenhuma frase. Segura o botão e volta a tentar."}
	}
	lower = normalize(lower)
	switch {
	// Navegação e pedidos críticos têm prioridade: "abre o ecrã de
	// agentes" é navegação (não list_agents) e "isola o WS-1042" é um
	// draft crítico (não prepare_action_draft genérico).
	case intentNavigate(lower) != "":
		dest := intentNavigate(lower)
		label := map[string]string{
			"overview": "Visão geral", "tactical": "Consola tática",
			"deception": "Opt-in e deception", "counter": "Contra-ofensiva",
			"forensics": "Perícia", "posture": "Postura",
			"agents": "Agentes",
		}[dest]
		return Response{Intent: "navigate", NavigateTo: dest,
			SpeechText: "A abrir " + coalesce(label, dest) + "."}
	case intentCritical(lower):
		// Bloqueio/kill-switch/token por voz: devolve SÓ um draft.
		return criticalDraft(lower)
	case intentPrepareAction(lower):
		// "prepara um rascunho... política crítica" deve ser draft, não resumo.
		return prepareActionDraft(lower)
	case intentSummaryIncidents(lower):
		return summaryIncidents(ctx, d, id)
	case intentPosture(lower):
		return getPosture(ctx, d, id)
	case intentVerifyChain(lower):
		return verifyChain(ctx, d, id)
	case intentListAgents(lower):
		return listAgents(ctx, d, id)
	default:
		return Response{Intent: "unknown",
			SpeechText: "Não percebi o pedido. Pede-me um resumo de incidentes, a postura, o estado dos agentes ou para abrir um ecrã."}
	}
}

var accentStrip = strings.NewReplacer(
	"á", "a", "à", "a", "ã", "a", "â", "a", "é", "e", "ê", "e",
	"í", "i", "ó", "o", "ô", "o", "õ", "o", "ú", "u", "ç", "c",
)

func normalize(s string) string { return accentStrip.Replace(s) }

func coalesce(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

var (
	reSummary    = regexp.MustCompile(`(resumo|lista|quantos|incidente|alerta|critic)`)
	rePosture    = regexp.MustCompile(`(postura|automation|automatiza|opt-?in|consentimento)`)
	reVerify     = regexp.MustCompile(`(cadeia|chain|integridade|forens|verifica.*(cadeia|chain))`)
	reAgents     = regexp.MustCompile(`(agente|agent|sensor|online|offline)`)
	rePrepare    = regexp.MustCompile(`(prepara|rascunho|draft|formulario|avaliar|politica|avalia)`)
	reKillSwitch = regexp.MustCompile(`(kill[- ]?switch|desliga|para tudo|emergencia)`)
	reBlock      = regexp.MustCompile(`(bloquei|bloquear|isola|isolate|block|quarant|cont(ei|er|em))`)
	reNavigate   = regexp.MustCompile(`(abre|abrir|vai para|mostra|ecra|ecrã|tela|pagina|página)`)
	reToken      = regexp.MustCompile(`(token legal|legal token|autorizacao legal)`)
)

func intentSummaryIncidents(s string) bool { return reSummary.MatchString(s) }
func intentPosture(s string) bool          { return rePosture.MatchString(s) }
func intentVerifyChain(s string) bool      { return reVerify.MatchString(s) }
func intentListAgents(s string) bool       { return reAgents.MatchString(s) }
func intentPrepareAction(s string) bool    { return rePrepare.MatchString(s) }
func intentCritical(s string) bool {
	return reKillSwitch.MatchString(s) || reBlock.MatchString(s) || reToken.MatchString(s)
}

func intentNavigate(s string) string {
	if !reNavigate.MatchString(s) {
		return ""
	}
	for dest, kw := range map[string][]string{
		"overview":  {"overview", "visao geral", "inicio"},
		"tactical":  {"tatica", "tactical", "incidentes"},
		"deception": {"deception", "canary", "honeypot", "tarpit"},
		"counter":   {"contra", "ledger", "offensiva"},
		"forensics": {"forens", "pericia", "atribuicao"},
		"posture":   {"postura"},
		"agents":    {"agentes", "agents"},
	} {
		for _, k := range kw {
			if strings.Contains(s, k) {
				return dest
			}
		}
	}
	return ""
}

// --- Intenções de leitura (respeitam RBAC + tenant do JWT) -------------------

func summaryIncidents(ctx context.Context, d Deps, id auth.Identity) Response {
	incs, _, err := d.Store.Incidents(ctx, id.ClientID, store.IncidentFilter{Limit: 200})
	if err != nil {
		return Response{Intent: "summary_incidents", SpeechText: "Não consegui ler os incidentes agora."}
	}
	open, critical := 0, 0
	var top []map[string]any
	for _, inc := range incs {
		active := inc.Status == "open" || inc.Status == "investigating"
		if active {
			open++
			if inc.Severity == 2 {
				critical++
			}
			if len(top) < 3 {
				top = append(top, map[string]any{
					"id": inc.ID, "severity": inc.SeverityLabel,
					"title": inc.Title, "status": inc.Status, "attack_stage": inc.AttackStage,
				})
			}
		}
	}
	speech := "Tens " + itoa(open) + " incidentes ativos"
	if critical > 0 {
		speech += ", " + itoa(critical) + " deles críticos"
	}
	speech += "."
	return Response{Intent: "summary_incidents", SpeechText: speech,
		Data: map[string]any{"active": open, "critical": critical, "top": top}}
}

func getPosture(ctx context.Context, d Deps, id auth.Identity) Response {
	pos, err := d.Store.Posture(ctx, id.ClientID)
	if err != nil {
		return Response{Intent: "get_posture", SpeechText: "Não consegui ler a postura agora."}
	}
	opts, _ := d.Store.OptIns(ctx, id.ClientID)
	enabled := []string{}
	for m, o := range opts {
		if o.Enabled {
			enabled = append(enabled, m)
		}
	}
	speech := "Postura atual: " + pos.AutomationLevel + "."
	if len(enabled) == 0 {
		speech += " Nenhum módulo opt-in ativo."
	} else {
		speech += " Módulos ativos: " + strings.Join(enabled, ", ") + "."
	}
	return Response{Intent: "get_posture", SpeechText: speech,
		Data: map[string]any{"automation_level": pos.AutomationLevel, "optins_ativos": enabled}}
}

func verifyChain(ctx context.Context, d Deps, id auth.Identity) Response {
	// RBAC forense idêntico ao endpoint HTTP: forensic_investigator, ou
	// admin COM MFA. Outros papéis recebem recusa educada (sem dados).
	allowed := id.Role == auth.RoleForensicInvestigator ||
		(id.Role == auth.RoleAdmin && id.MFA)
	if !allowed {
		return Response{Intent: "verify_chain",
			SpeechText: "Verificação da cadeia forense exige papel de perito ou administrador com MFA."}
	}
	src := forensics.Source{StoreDir: d.ForensicsStoreDir, CoreDir: d.ForensicsDir}
	res, err := forensics.VerifyChainOfCustody(src, id.ClientID)
	if err != nil {
		return Response{Intent: "verify_chain", SpeechText: "Não consegui verificar a cadeia agora."}
	}
	speech := "Cadeia forense com " + itoa(res.Checked) + " registos verificados: "
	if res.Valid {
		speech += "íntegra."
	} else if res.TamperedSeq != nil {
		speech += "detetada adulteração no registo " + itoa(int(*res.TamperedSeq)) + "."
	} else {
		speech += "detetada adulteração."
	}
	return Response{Intent: "verify_chain", SpeechText: speech,
		Data: map[string]any{"valid": res.Valid, "checked": res.Checked, "detail": res.Detail}}
}

func listAgents(ctx context.Context, d Deps, id auth.Identity) Response {
	if d.Core == nil {
		return Response{Intent: "list_agents", SpeechText: "Core indisponível: não consigo listar agentes."}
	}
	lctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	resp, err := d.Core.ListAgents(lctx, listAgentsRequest(id.ClientID))
	if err != nil {
		return Response{Intent: "list_agents", SpeechText: "Core indisponível: não consigo listar agentes agora."}
	}
	online, total := 0, len(resp.Agents)
	agents := make([]map[string]any, 0, total)
	for _, a := range resp.Agents {
		st := strings.ToLower(strings.TrimSpace(a.GetStatus()))
		if st == "enabled" || st == "on" || st == "online" {
			online++
		}
		agents = append(agents, map[string]any{
			"agent_id": a.GetAgentId(), "status": a.GetStatus(),
			"os": a.GetOs(), "last_seen_ms": a.GetLastSeenMs(),
		})
	}
	return Response{Intent: "list_agents",
		SpeechText: itoa(online) + " de " + itoa(total) + " agentes online.",
		Data:       map[string]any{"online": online, "total": total, "agents": agents}}
}

func itoa(n int) string { return strconv.Itoa(n) }

// --- Drafts (nunca executam; a UI exige revisão + clique explícito) ----------

var (
	reIP       = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reHost     = regexp.MustCompile(`(?i)\b[a-z][a-z0-9]*-\d+\b|\b[a-z]{2,}\d+\b`)
	reScore    = regexp.MustCompile(`(\d+(?:[.,]\d+)?)\s*(%|por cento)?`)
	reScorePct = regexp.MustCompile(`(\d+(?:[.,]\d+)?)\s*(?:%|por cento)`)
)

// prepareActionDraft: pré-preenche o formulário de policy/evaluate.
func prepareActionDraft(lower string) Response {
	target := ""
	if m := reIP.FindString(lower); m != "" {
		target = m
	} else if m := reHost.FindString(lower); m != "" {
		target = m
	}
	severity := 0
	switch {
	case strings.Contains(lower, "critic"):
		severity = 2
	case strings.Contains(lower, "warning") || strings.Contains(lower, "aviso"):
		severity = 1
	}
	canary := strings.Contains(lower, "canary")
	score := 0.0
	// Score: procura primeiro "<n>%" / "<n> por cento" (explícito); senão
	// o primeiro número que NÃO faça parte de um IP/host já extraído.
	parseScore := func(s string) float64 {
		s = strings.ReplaceAll(s, ",", ".")
		if strings.Contains(s, ".") {
			parts := strings.SplitN(s, ".", 2)
			ip, frac, den := 0.0, 0.0, 1.0
			for _, ch := range parts[0] {
				if ch >= '0' && ch <= '9' {
					ip = ip*10 + float64(ch-'0')
				}
			}
			for _, ch := range parts[1] {
				if ch >= '0' && ch <= '9' {
					frac = frac*10 + float64(ch-'0')
					den *= 10
				}
			}
			return ip + frac/den
		}
		f := 0.0
		for _, ch := range s {
			if ch >= '0' && ch <= '9' {
				f = f*10 + float64(ch-'0')
			}
		}
		return f
	}
	if m := reScorePct.FindStringSubmatch(lower); m != nil {
		score = parseScore(m[1]) / 100
	} else {
		rest := lower
		if target != "" {
			rest = strings.Replace(rest, target, " ", 1)
		}
		if m := reScore.FindStringSubmatch(rest); m != nil {
			if m[2] == "%" || m[2] == "por cento" {
				score = parseScore(m[1]) / 100
			} else {
				score = parseScore(m[1])
				if score > 1 {
					score /= 100 // "93" sem % = percentagem implícita (draft revisto)
				}
			}
		}
	}
	draft := map[string]any{
		"target":       target,
		"canary_touch": canary,
		"ml_score":     score,
		"severity":     severity,
	}
	return Response{
		Intent:                     "prepare_action_draft",
		NavigateTo:                 "tactical",
		Draft:                      draft,
		RequiresManualConfirmation: true,
		SpeechText:                 "Preparei um rascunho no avaliador de política. Revê e confirma manualmente.",
	}
}

// criticalDraft: pedidos de bloqueio/kill-switch/token devolvem APENAS um
// draft pré-preenchido para o formulário da UI. Nada é despachado.
func criticalDraft(lower string) Response {
	target := ""
	if m := reIP.FindString(lower); m != "" {
		target = m
	} else if m := reHost.FindString(lower); m != "" {
		target = m
	}
	kind := "action"
	switch {
	case reKillSwitch.MatchString(lower):
		kind = "kill_switch"
	case reToken.MatchString(lower):
		kind = "legal_token"
	case strings.Contains(lower, "isola") || strings.Contains(lower, "isolate"):
		kind = "isolate_endpoint"
	case strings.Contains(lower, "quarant"):
		kind = "kill_and_quarantine"
	default:
		kind = "block_ip"
	}
	return Response{
		Intent:                     "prepare_action_draft",
		NavigateTo:                 "counter",
		Draft:                      map[string]any{"kind": kind, "target": target},
		RequiresManualConfirmation: true,
		SpeechText:                 "A voz não executa ações críticas. Preparei um rascunho: revê, confirma visualmente e submete com MFA e 4 olhos.",
	}
}

func listAgentsRequest(clientID string) *corepb.ListAgentsRequest {
	return &corepb.ListAgentsRequest{ClientId: clientID}
}
