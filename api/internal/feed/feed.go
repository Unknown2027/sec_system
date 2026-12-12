// Package feed: ingestão do feed real de incidentes (Prompt 4).
//
// Consome os mesmos registos publicados nos tópicos Kafka
// `telemetry.correlated` (CorrelatedIncident do pipeline) e `decisions`
// (DecisionRecord do pipeline / AuditEntry do Core) a partir de ficheiros
// JSONL — o equivalente sem-broker usado pelo harness E2E e pelo
// forensics `serve --file`. Com broker real, basta publicar as mesmas
// linhas JSON nos paths configurados (ou trocar ReadBatch por um reader
// Kafka que entregue []byte idênticos).
//
// Regra fail-closed: linha malformada ou ficheiro ilegível (exceto
// inexistente durante o warm-up) devolve erro — nunca inventa incidentes.
package feed

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fcf/api/internal/store"
)

// TIContext espelha pipeline/kafka.TIContext (Prompt 7).
type TIContext struct {
	Indicator    string   `json:"indicator"`
	Source       string   `json:"source"`
	Reputation   string   `json:"reputation,omitempty"`
	Score        float64  `json:"score,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	ASN          string   `json:"asn,omitempty"`
	Geo          string   `json:"geo,omitempty"`
	AbuseContact string   `json:"abuse_contact,omitempty"`
}

// Correlated é o registo de `telemetry.correlated` (pipeline/kafka correlator).
type Correlated struct {
	IncidentID   string      `json:"incident_id"`
	ClientID     string      `json:"client_id"`
	Host         string      `json:"host"`
	Stages       []string    `json:"stages"`
	EventIDs     []string    `json:"event_ids"`
	MaxSeverity  int         `json:"max_severity"`
	StartedAtMs  int64       `json:"started_at_ms"`
	LastAtMs     int64       `json:"last_at_ms"`
	ThreatIntel  []TIContext `json:"threat_intel,omitempty"`
	TIScore      float64     `json:"ti_score,omitempty"`
	TITags       []string    `json:"ti_tags,omitempty"`
	TIIndicators []string    `json:"ti_indicators,omitempty"`
	TIReputation string      `json:"ti_reputation,omitempty"`
	Indicators   []string    `json:"indicators,omitempty"`
}

// Decision é o registo de `decisions`: superset do DecisionRecord do
// pipeline (com severity/incident_id/published_at_ms/attributes) e do
// AuditEntry do Core (reason/ttps/attack_stage/rationale, sem severidade
// nem incident_id — derivado de event_id "incident:<id>" ou attributes).
type Decision struct {
	EventID           string            `json:"event_id"`
	ClientID          string            `json:"client_id"`
	Kind              string            `json:"kind"`
	Severity          *int              `json:"severity,omitempty"`
	DecisionID        string            `json:"decision_id"`
	Approved          bool              `json:"approved"`
	Confidence        float32           `json:"confidence"`
	Rationale         string            `json:"rationale,omitempty"`
	Reason            string            `json:"reason,omitempty"`
	MatchedRuleID     string            `json:"matched_rule_id,omitempty"`
	AttackStage       string            `json:"attack_stage,omitempty"`
	TTPs              []string          `json:"ttps,omitempty"`
	IncidentID        string            `json:"incident_id,omitempty"`
	ForensicRef       string            `json:"forensic_ref,omitempty"`
	DecisionSignature string            `json:"decision_signature,omitempty"`
	Attributes        map[string]string `json:"attributes,omitempty"`
	PublishedAtMs     int64             `json:"published_at_ms,omitempty"`
}

// ReadJSONL lê um ficheiro JSONL tipado. Ficheiro inexistente => vazio
// (warm-up); linha malformada => erro (fail-closed, nunca salta em silêncio).
func ReadJSONL[T any](path string) ([]T, error) {
	if strings.TrimSpace(path) == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("abrir feed %s: %w", path, err)
	}
	defer f.Close()
	out := []T{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(sc.Text())
		if s == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			return nil, fmt.Errorf("feed %s linha %d malformada: %w", path, line, err)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("ler feed %s: %w", path, err)
	}
	return out, nil
}

func decisionIncidentID(d Decision) string {
	if d.IncidentID != "" {
		return d.IncidentID
	}
	if d.Attributes != nil && d.Attributes["incident_id"] != "" {
		return d.Attributes["incident_id"]
	}
	// Evento correlacionado do pipeline: "incident:<incident_id>".
	if strings.HasPrefix(d.EventID, "incident:") {
		return strings.TrimPrefix(d.EventID, "incident:")
	}
	return ""
}

func severityOf(d Decision) int {
	if d.Severity != nil {
		return *d.Severity
	}
	// AuditEntry do Core não tem severidade: derivar das mesmas soleiras
	// do Policy Engine (canary-high-ml >0.85) e do scoreTone do dashboard.
	switch {
	case d.Confidence > 0.85:
		return 2
	case d.Confidence > 0.5:
		return 1
	default:
		return 0
	}
}

func decisionTitle(host, decisionID string) string {
	if host != "" {
		return "Cadeia de ataque correlacionada em " + host
	}
	return "Decisão XAI " + decisionID
}

// Merge funde cadeias correlacionadas + decisões por (client_id, incident_id).
// A decisão mais recente (PublishedAtMs; empate = última do ficheiro) governa
// ml_score/rationale/ttps/stage/rule/approved. Decisões sem incident_id
// geram um incidente determinístico por evento ("evt:<event_id>").
func Merge(correlated []Correlated, decisions []Decision) []*store.Incident {
	byKey := map[string]*store.Incident{}
	get := func(clientID, id string) *store.Incident {
		k := clientID + "\x00" + id
		inc := byKey[k]
		if inc == nil {
			inc = &store.Incident{ID: id, ClientID: clientID, Status: "open"}
			byKey[k] = inc
		}
		return inc
	}
	for _, c := range correlated {
		if c.ClientID == "" || c.IncidentID == "" {
			continue
		}
		inc := get(c.ClientID, c.IncidentID)
		inc.Host = c.Host
		inc.Title = decisionTitle(c.Host, c.IncidentID)
		inc.Stages = append([]string(nil), c.Stages...)
		inc.EventIDs = append([]string(nil), c.EventIDs...)
		inc.Severity = c.MaxSeverity
		inc.FirstSeenMs = c.StartedAtMs
		inc.LastSeenMs = c.LastAtMs
		// Prompt 7: TI agregada (explícita ou calculada dos contextos).
		inc.TIScore = c.TIScore
		inc.TITags = append([]string(nil), c.TITags...)
		inc.TIIndicators = append([]string(nil), c.TIIndicators...)
		inc.TIReputation = c.TIReputation
		if inc.TIScore == 0 || inc.TIReputation == "" {
			for _, ti := range c.ThreatIntel {
				if ti.Score > inc.TIScore {
					inc.TIScore = ti.Score
				}
				if ti.Reputation == "malicious" {
					inc.TIReputation = "malicious"
				} else if ti.Reputation == "suspicious" && inc.TIReputation != "malicious" {
					inc.TIReputation = "suspicious"
				}
				if !contains(inc.TIIndicators, ti.Indicator) && ti.Indicator != "" {
					inc.TIIndicators = append(inc.TIIndicators, ti.Indicator)
				}
				for _, t := range ti.Tags {
					if !contains(inc.TITags, t) {
						inc.TITags = append(inc.TITags, t)
					}
				}
			}
		}
	}
	// Decisões por incidente, ordenadas por instante (Publicado; 0 = ordem do ficheiro).
	type dkey struct {
		client, incident string
	}
	groups := map[dkey][]Decision{}
	order := []dkey{}
	for _, d := range decisions {
		if d.ClientID == "" || d.DecisionID == "" {
			continue
		}
		incID := decisionIncidentID(d)
		if incID == "" {
			incID = "evt:" + d.EventID
		}
		k := dkey{d.ClientID, incID}
		if _, ok := groups[k]; !ok {
			order = append(order, k)
		}
		groups[k] = append(groups[k], d)
	}
	for _, k := range order {
		ds := groups[k]
		sort.SliceStable(ds, func(i, j int) bool { return ds[i].PublishedAtMs < ds[j].PublishedAtMs })
		inc := get(k.client, k.incident)
		ids := make([]string, 0, len(ds))
		last := ds[len(ds)-1]
		for _, d := range ds {
			ids = append(ids, d.DecisionID)
			if d.EventID != "" && !contains(inc.EventIDs, d.EventID) {
				inc.EventIDs = append(inc.EventIDs, d.EventID)
			}
		}
		inc.DecisionIDs = ids
		inc.DecisionID = last.DecisionID
		inc.Approved = last.Approved
		inc.MLScore = last.Confidence
		inc.Rationale = last.Rationale
		if inc.Rationale == "" {
			inc.Rationale = last.Reason
		}
		inc.MatchedRuleID = last.MatchedRuleID
		inc.AttackStage = last.AttackStage
		inc.TTPs = append([]string(nil), last.TTPs...)
		inc.ForensicRef = last.ForensicRef
		if inc.ForensicRef == "" && last.Attributes != nil {
			inc.ForensicRef = last.Attributes["forensic_ref"]
		}
		if inc.Host == "" && last.Attributes != nil {
			inc.Host = last.Attributes["host"]
		}
		if strings.HasPrefix(k.incident, "evt:") && inc.Title == "" {
			inc.Title = decisionTitle(inc.Host, last.DecisionID)
		}
		if sev := severityOf(last); sev > inc.Severity {
			inc.Severity = sev
		}
		ts := last.PublishedAtMs
		if ts == 0 {
			ts = time.Now().UnixMilli()
		}
		if inc.FirstSeenMs == 0 || ts < inc.FirstSeenMs {
			inc.FirstSeenMs = ts
		}
		if ts > inc.LastSeenMs {
			inc.LastSeenMs = ts
		}
	}
	out := make([]*store.Incident, 0, len(byKey))
	for _, inc := range byKey {
		if inc.Title == "" {
			inc.Title = decisionTitle(inc.Host, inc.ID)
		}
		out = append(out, inc)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].ClientID != out[j].ClientID {
			return out[i].ClientID < out[j].ClientID
		}
		if out[i].LastSeenMs != out[j].LastSeenMs {
			return out[i].LastSeenMs > out[j].LastSeenMs
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// Load lê ambos os feeds e devolve os incidentes mesclados.
func Load(correlatedPath, decisionsPath string) ([]*store.Incident, error) {
	corr, err := ReadJSONL[Correlated](correlatedPath)
	if err != nil {
		return nil, err
	}
	decs, err := ReadJSONL[Decision](decisionsPath)
	if err != nil {
		return nil, err
	}
	return Merge(corr, decs), nil
}

// Ingest persiste todos os incidentes mesclados; devolve quantos foram
// escritos e quais mudaram face ao estado anterior (para broadcast SSE).
func Ingest(ctx context.Context, st store.Store, correlatedPath, decisionsPath string) (int, []*store.Incident, error) {
	incs, err := Load(correlatedPath, decisionsPath)
	if err != nil {
		return 0, nil, err
	}
	changed := []*store.Incident{}
	for _, inc := range incs {
		old, found, err := st.Incident(ctx, inc.ClientID, inc.ID)
		if err != nil {
			return len(changed), changed, err
		}
		saved, err := st.PutIncident(ctx, inc)
		if err != nil {
			return len(changed), changed, err
		}
		if !found || !sameIncident(old, saved) {
			changed = append(changed, saved)
		}
	}
	return len(incs), changed, nil
}

func sameIncident(a, b *store.Incident) bool {
	return a.LastSeenMs == b.LastSeenMs && a.DecisionID == b.DecisionID &&
		a.MLScore == b.MLScore && a.Rationale == b.Rationale &&
		a.Status == b.Status && a.Severity == b.Severity &&
		len(a.EventIDs) == len(b.EventIDs) && len(a.DecisionIDs) == len(b.DecisionIDs) &&
		// Prompt 7: mudança só de TI também deve disparar broadcast SSE.
		a.TIScore == b.TIScore && a.TIReputation == b.TIReputation &&
		len(a.TITags) == len(b.TITags) && len(a.TIIndicators) == len(b.TIIndicators) &&
		a.MatchedRuleID == b.MatchedRuleID && a.AttackStage == b.AttackStage &&
		len(a.Stages) == len(b.Stages) && len(a.TTPs) == len(b.TTPs) &&
		a.Host == b.Host && a.ForensicRef == b.ForensicRef
}

// Hub é o barramento SSE por tenant: Publish entrega (bloqueante apenas
// até ao buffer do subscritor lento, que é descartado) eventos JSON.
type Hub struct {
	mu   sync.Mutex
	subs map[string]map[chan []byte]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[string]map[chan []byte]struct{}{}} }

// Subscribe regista um canal; unsubscribe remove-o (idempotente).
func (h *Hub) Subscribe(clientID string) (chan []byte, func()) {
	if h == nil {
		return nil, func() {}
	}
	ch := make(chan []byte, 32)
	h.mu.Lock()
	if h.subs[clientID] == nil {
		h.subs[clientID] = map[chan []byte]struct{}{}
	}
	h.subs[clientID][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if m, ok := h.subs[clientID]; ok {
			delete(m, ch)
		}
	}
}

// Publish serializa e entrega a todos os subscritores do tenant do incidente.
func (h *Hub) Publish(inc *store.Incident) {
	if h == nil || inc == nil {
		return
	}
	b, err := json.Marshal(inc)
	if err != nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[inc.ClientID] {
		select {
		case ch <- b:
		default: // subscritor lento: descarta (o cliente reconcilia via GET)
		}
	}
}

// Watcher faz poll dos ficheiros do feed e publica alterações no hub.
// Erro de parse é devolvido via onErr (o chamador decide: log + continuar
// com o último estado válido; nunca persiste dados inventados).
func Watcher(ctx context.Context, st store.Store, hub *Hub, correlatedPath, decisionsPath string, interval time.Duration, onErr func(error)) {
	if interval <= 0 {
		interval = 2 * time.Second
	}
	tick := func() {
		_, changed, err := Ingest(ctx, st, correlatedPath, decisionsPath)
		if err != nil {
			if onErr != nil {
				onErr(err)
			}
			return
		}
		for _, inc := range changed {
			hub.Publish(inc)
		}
	}
	tick() // carga inicial imediata (warm-up tolera ficheiros ausentes)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}
