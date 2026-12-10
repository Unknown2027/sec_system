// correlator — motor de correlação temporal (Passo 4).
//
// Agrupa eventos por (client_id, host/src_ip) em janelas temporais e deteta
// cadeias multi-etapa (kill chain): reconhecimento/port-scan -> força bruta ->
// movimento lateral -> toque em canary -> C2 beaconing/exfiltração. Quando uma
// cadeia atinge o limiar, emite um único evento correlacionado com incident_id.
package main

import (
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Stage é um estágio da cadeia de ataque.
type Stage string

const (
	StageRecon        Stage = "recon"
	StageBruteForce   Stage = "brute_force"
	StageLateral      Stage = "lateral_movement"
	StageCanary       Stage = "canary_hit"
	StageC2           Stage = "c2_beaconing"
	StageExfiltration Stage = "exfiltration"
)

var stageIndex = map[Stage]int{
	StageRecon: 0, StageBruteForce: 1, StageLateral: 2,
	StageCanary: 3, StageC2: 4, StageExfiltration: 5,
}

// classifyStage mapeia kind/payload/atributos para o estágio ("" = n/a).
func classifyStage(e Event) Stage {
	s := strings.ToLower(e.Payload + " " + e.Kind)
	for k, v := range e.Attributes {
		s += " " + strings.ToLower(k+" "+v)
	}
	switch {
	case e.Kind == "canary_hit" || e.CanaryID != "":
		return StageCanary
	case strings.Contains(s, "beacon"):
		return StageC2
	case strings.Contains(s, "exfiltr") || e.Kind == "dlp_violation":
		return StageExfiltration
	case strings.Contains(s, "brute") || strings.Contains(s, "password spray") || strings.Contains(s, "credential"):
		return StageBruteForce
	case strings.Contains(s, "lateral") || strings.Contains(s, "psexec") || strings.Contains(s, "pass-the-hash"):
		return StageLateral
	case strings.Contains(s, "port scan") || strings.Contains(s, "port-scan") || strings.Contains(s, "recon"):
		return StageRecon
	case e.Kind == "network_traffic":
		return StageRecon
	default:
		return ""
	}
}

// CorrelatedIncident é a cadeia multi-etapa detetada.
type CorrelatedIncident struct {
	IncidentID  string      `json:"incident_id"`
	ClientID    string      `json:"client_id"`
	Host        string      `json:"host"`
	Stages      []Stage     `json:"stages"`
	EventIDs    []string    `json:"event_ids"`
	MaxSeverity int         `json:"max_severity"`
	StartedAtMs int64       `json:"started_at_ms"`
	LastAtMs    int64       `json:"last_at_ms"`
	ThreatIntel []TIContext `json:"threat_intel,omitempty"`
}

func joinStages(stages []Stage) string {
	parts := make([]string, len(stages))
	for i, s := range stages {
		parts[i] = string(s)
	}
	return strings.Join(parts, "->")
}

// ToEvent converte a cadeia num NormalizedEvent (kind anomaly) para o Core.
func (inc CorrelatedIncident) ToEvent() Event {
	attrs := map[string]string{
		"incident_id":  inc.IncidentID,
		"host":         inc.Host,
		"chain_stages": joinStages(inc.Stages),
		"event_count":  strconv.Itoa(len(inc.EventIDs)),
	}
	return Event{
		EventID: "incident:" + inc.IncidentID, ClientID: inc.ClientID,
		Kind: "anomaly", Source: "pipeline:correlator", Severity: inc.MaxSeverity,
		Attributes:     attrs,
		Payload:        "Cadeia de ataque correlacionada (" + joinStages(inc.Stages) + ") em " + inc.Host,
		TimestampUtcMs: inc.LastAtMs,
	}
}

type windowKey struct{ client, host string }

type windowState struct {
	stages    map[Stage]struct{}
	eventIDs  []string
	maxSev    int
	startedMs int64
	lastMs    int64
}

// Correlator mantém janelas temporais por (client_id, host).
type Correlator struct {
	mu        sync.Mutex
	window    time.Duration
	minStages int
	windows   map[windowKey]*windowState
	seq       int
}

// NewCorrelator cria o motor com janela temporal e nº mínimo de estágios.
func NewCorrelator(window time.Duration, minStages int) *Correlator {
	if window <= 0 {
		window = 15 * time.Minute
	}
	if minStages < 2 {
		minStages = 2
	}
	return &Correlator{window: window, minStages: minStages, windows: map[windowKey]*windowState{}}
}

// Observe regista um evento e devolve um incidente quando a cadeia atinge o
// limiar de estágios distintos progressivos dentro da janela.
func (c *Correlator) Observe(e Event) *CorrelatedIncident {
	stage, host := classifyStage(e), e.HostKey()
	if stage == "" || host == "" {
		return nil
	}
	ts := e.TimestampUtcMs
	if ts <= 0 {
		ts = time.Now().UnixMilli()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := windowKey{e.ClientID, host}
	w := c.windows[key]
	if w == nil || ts-w.lastMs > c.window.Milliseconds() {
		w = &windowState{stages: map[Stage]struct{}{}, startedMs: ts}
		c.windows[key] = w
	}
	w.stages[stage] = struct{}{}
	w.eventIDs = append(w.eventIDs, e.EventID)
	if e.Severity > w.maxSev {
		w.maxSev = e.Severity
	}
	if ts < w.startedMs {
		w.startedMs = ts
	}
	w.lastMs = ts
	if len(w.stages) < c.minStages {
		return nil
	}
	stages := sortedStages(w.stages)
	c.seq++
	inc := &CorrelatedIncident{
		IncidentID: incidentID(e.ClientID, host, w.startedMs, c.seq),
		ClientID:   e.ClientID, Host: host, Stages: stages,
		EventIDs:    append([]string(nil), w.eventIDs...),
		MaxSeverity: w.maxSev, StartedAtMs: w.startedMs, LastAtMs: w.lastMs,
	}
	delete(c.windows, key) // cadeia emitida; próximos eventos abrem nova janela
	return inc
}

func sortedStages(set map[Stage]struct{}) []Stage {
	out := make([]Stage, 0, len(set))
	for s := range set {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return stageIndex[out[i]] < stageIndex[out[j]] })
	return out
}

func incidentID(client, host string, startedMs int64, seq int) string {
	safe := strings.NewReplacer("/", "-", ":", "-", " ", "-").Replace(host)
	return "inc-" + client + "-" + safe + "-" + strconv.FormatInt(startedMs, 10) + "-" + strconv.Itoa(seq)
}
