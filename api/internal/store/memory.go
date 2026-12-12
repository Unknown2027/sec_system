package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// MemoryStore é a implementação volátil de Store (testes/dev sem DB).
// Mesma semântica da antiga Store em memória; a cadeia de auditoria passa
// a ser por tenant (client_id), como na implementação PostgreSQL.
type MemoryStore struct {
	mu        sync.Mutex
	posture   map[string]string
	optins    map[string]map[string]OptIn
	protected map[string]map[string]bool
	canaries  map[string]map[string]Canary
	approvals map[string]*Approval
	tokens    map[string]*LegalTokenRecord
	pending   map[string]*PendingAction
	incidents map[string]map[string]*Incident // clientID -> id -> Incident
	users     map[string]map[string]User      // clientID -> subject -> User
	connectors map[string]map[string]*Connector // clientID -> id -> Connector
	deliveries map[string]map[string]*Delivery  // clientID -> id -> Delivery
	tenants   map[string]Tenant                // clientID -> Tenant (Prompt 12)
	plans     map[string]TenantPlanDTO         // clientID -> plano (Prompt 12)
	audit     []AuditEntry
	auditLast map[string]AuditEntry // último hash/seq por tenant
}

var _ Store = (*MemoryStore)(nil)

// NewMemory cria um MemoryStore vazio.
func NewMemory() *MemoryStore {
	return &MemoryStore{
		posture: map[string]string{}, optins: map[string]map[string]OptIn{},
		protected: map[string]map[string]bool{}, canaries: map[string]map[string]Canary{},
		approvals: map[string]*Approval{}, tokens: map[string]*LegalTokenRecord{},
		pending: map[string]*PendingAction{}, incidents: map[string]map[string]*Incident{},
		users: map[string]map[string]User{}, connectors: map[string]map[string]*Connector{},
		deliveries: map[string]map[string]*Delivery{},
		tenants:   map[string]Tenant{}, plans: map[string]TenantPlanDTO{},
		auditLast: map[string]AuditEntry{},
	}
}

// New preservado por compatibilidade de chamadas antigas (alias de NewMemory).
func New() *MemoryStore { return NewMemory() }

func (s *MemoryStore) Close() {}

func nowMs() int64 { return time.Now().UnixMilli() }

// hashAudit calcula SHA256(JSON(entry com Hash="")) — fórmula partilhada
// com o PostgresStore (AuditEntry é serializado igual nas duas).
func hashAudit(e AuditEntry) string {
	e.Hash = ""
	raw, _ := json.Marshal(e)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *MemoryStore) Audit(_ context.Context, actor, clientID, action, detail string) (AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	last := s.auditLast[clientID]
	e := AuditEntry{
		Seq: last.Seq + 1, TimestampMs: nowMs(), Actor: actor, ClientID: clientID,
		Action: action, Detail: detail, PrevHash: last.Hash,
	}
	e.Hash = hashAudit(e)
	s.audit = append(s.audit, e)
	s.auditLast[clientID] = e
	return e, nil
}

func (s *MemoryStore) AuditLog(_ context.Context, clientID string) ([]AuditEntry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []AuditEntry{}
	for _, e := range s.audit {
		if clientID == "" || e.ClientID == clientID {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *MemoryStore) SetPosture(_ context.Context, clientID, level string) error {
	if !ValidAutomation[level] {
		return fmt.Errorf("automation_level inválido %q (observe|dry_run|auto_contain)", level)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.posture[clientID] = level
	return nil
}

func (s *MemoryStore) Posture(_ context.Context, clientID string) (Posture, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lvl := s.posture[clientID]
	if lvl == "" {
		lvl = "observe"
	}
	return Posture{ClientID: clientID, AutomationLevel: lvl}, nil
}

func (s *MemoryStore) SetOptIn(_ context.Context, clientID, module string, o OptIn) error {
	if !ValidModules[module] {
		return fmt.Errorf("módulo opt-in desconhecido %q", module)
	}
	if o.Enabled && !ConsentValid(o.ConsentRecordRef) {
		return fmt.Errorf("consent_record_ref obrigatório e válido para ativar %s (INV-1)", module)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.optins[clientID] == nil {
		s.optins[clientID] = map[string]OptIn{}
	}
	s.optins[clientID][module] = o
	return nil
}

func (s *MemoryStore) OptIns(_ context.Context, clientID string) (map[string]OptIn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]OptIn{"ueba": {}, "dlp": {}, "network_traffic": {}}
	for k, v := range s.optins[clientID] {
		out[k] = v
	}
	return out, nil
}

func (s *MemoryStore) AddProtected(_ context.Context, clientID, asset string) error {
	asset = strings.TrimSpace(asset)
	if asset == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.protected[clientID] == nil {
		s.protected[clientID] = map[string]bool{}
	}
	s.protected[clientID][strings.ToLower(asset)] = true
	return nil
}

func (s *MemoryStore) RemoveProtected(_ context.Context, clientID, asset string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.protected[clientID] == nil {
		return false, nil
	}
	k := strings.ToLower(strings.TrimSpace(asset))
	_, ok := s.protected[clientID][k]
	delete(s.protected[clientID], k)
	return ok, nil
}

func (s *MemoryStore) IsProtected(_ context.Context, clientID, target string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.protected[clientID][strings.ToLower(strings.TrimSpace(target))], nil
}

func (s *MemoryStore) ProtectedAssets(_ context.Context, clientID string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	for a := range s.protected[clientID] {
		out = append(out, a)
	}
	sort.Strings(out)
	return out, nil
}

func (s *MemoryStore) AddCanary(_ context.Context, c Canary) (Canary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canaries[c.ClientID] == nil {
		s.canaries[c.ClientID] = map[string]Canary{}
	}
	if c.CreatedAt == 0 {
		c.CreatedAt = nowMs()
	}
	s.canaries[c.ClientID][c.ID] = c
	return c, nil
}

func (s *MemoryStore) Canaries(_ context.Context, clientID string) ([]Canary, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Canary{}
	for _, c := range s.canaries[clientID] {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (s *MemoryStore) RemoveCanary(_ context.Context, clientID, id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canaries[clientID] == nil {
		return false, nil
	}
	_, ok := s.canaries[clientID][id]
	delete(s.canaries[clientID], id)
	return ok, nil
}

// deriveApproval preenche Approvers/Roles a partir de requester/confirmer
// quando estão vazios (registos antigos escritos só com as listas).
func deriveApproval(a *Approval) {
	if len(a.Approvers) == 0 && a.RequesterSubject != "" {
		a.Approvers = []string{a.RequesterSubject}
		if a.ConfirmerSubject != "" {
			a.Approvers = append(a.Approvers, a.ConfirmerSubject)
		}
	}
	if len(a.Roles) == 0 && a.ConfirmerRole != "" {
		a.Roles = []string{a.ConfirmerRole}
	}
}

func cloneApproval(a *Approval) *Approval {
	if a == nil {
		return nil
	}
	cp := *a
	cp.Approvers = append([]string{}, a.Approvers...)
	cp.Roles = append([]string{}, a.Roles...)
	deriveApproval(&cp)
	return &cp
}

func (s *MemoryStore) PutApproval(_ context.Context, a *Approval) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := cloneApproval(a)
	if cp.Status == "" {
		cp.Status = ApprovalPending
	}
	s.approvals[a.ID] = cp
	return nil
}

func (s *MemoryStore) Approval(_ context.Context, id, clientID string) (*Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.approvals[id]
	if !ok || a.ClientID != clientID {
		return nil, false, nil
	}
	return cloneApproval(a), true, nil
}

func (s *MemoryStore) FindApproval(_ context.Context, clientID, actionType, target, caseID string) (*Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *Approval
	for _, a := range s.approvals {
		if a.ClientID != clientID || a.Status != ApprovalApproved {
			continue // 4-olhos só conta aprovados de verdade
		}
		if a.ActionType == actionType && a.Target == target && (caseID == "" || a.CaseID == caseID) {
			if best == nil || a.CreatedAt >= best.CreatedAt {
				best = a
			}
		}
	}
	if best == nil {
		return nil, false, nil
	}
	return cloneApproval(best), true, nil
}

// ConfirmApproval transitions pending -> approved atomicamente. Devolve
// (nil,false,nil) se o pedido não existe, não está pending, ou (defensivo)
// o confirmer é o próprio requester.
func (s *MemoryStore) ConfirmApproval(_ context.Context, id, clientID, confirmerSubject, confirmerRole string) (*Approval, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.approvals[id]
	if !ok || a.ClientID != clientID || a.Status != ApprovalPending {
		return nil, false, nil
	}
	if a.RequesterSubject != "" && a.RequesterSubject == confirmerSubject {
		return nil, false, nil
	}
	a.Status = ApprovalApproved
	a.ConfirmerSubject = confirmerSubject
	a.ConfirmerRole = confirmerRole
	a.ConfirmedAtMs = nowMs()
	// Lista pública derivada: exatamente requester + confirmer (nunca o
	// requester sozinho após confirmação).
	if a.RequesterSubject != "" {
		a.Approvers = []string{a.RequesterSubject, confirmerSubject}
	} else if len(a.Approvers) < 2 {
		a.Approvers = append(a.Approvers, confirmerSubject)
	}
	if len(a.Roles) == 0 || (len(a.Roles) == 1 && a.Roles[0] != confirmerRole && a.RequesterSubject != "") {
		// mantém o papel do requester se já tiver 1; adiciona o do confirmer
		found := false
		for _, r := range a.Roles {
			if r == confirmerRole {
				found = true
			}
		}
		if !found {
			a.Roles = append(a.Roles, confirmerRole)
		}
	}
	return cloneApproval(a), true, nil
}

func (s *MemoryStore) PendingApprovals(_ context.Context, clientID string) ([]*Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*Approval{}
	for _, a := range s.approvals {
		if a.ClientID == clientID && a.Status == ApprovalPending {
			out = append(out, cloneApproval(a))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out, nil
}

func (s *MemoryStore) UpsertUser(_ context.Context, u User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.users[u.ClientID] == nil {
		s.users[u.ClientID] = map[string]User{}
	}
	s.users[u.ClientID][u.Subject] = u
	return nil
}

func (s *MemoryStore) Users(_ context.Context, clientID string) ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []User{}
	for _, u := range s.users[clientID] {
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out, nil
}

func (s *MemoryStore) DeleteUser(_ context.Context, clientID, subject string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.users[clientID][subject]
	delete(s.users[clientID], subject)
	return ok, nil
}

func (s *MemoryStore) PutToken(_ context.Context, t *LegalTokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *t
	s.tokens[cp.TokenID] = &cp
	return nil
}

func (s *MemoryStore) TokenRevoked(_ context.Context, tokenID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[tokenID]
	return !ok || t.Revoked, nil
}

func (s *MemoryStore) RevokeToken(_ context.Context, tokenID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[tokenID]
	if !ok {
		return false, nil
	}
	t.Revoked = true
	return true, nil
}

func (s *MemoryStore) RevokeByCase(_ context.Context, clientID, caseID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, t := range s.tokens {
		if t.ClientID == clientID && t.CaseID == caseID && !t.Revoked {
			t.Revoked = true
			n++
		}
	}
	return n, nil
}

func (s *MemoryStore) PutPending(_ context.Context, p *PendingAction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *p
	s.pending[cp.ActionID] = &cp
	return nil
}

func (s *MemoryStore) Pending(_ context.Context, clientID string) ([]*PendingAction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*PendingAction{}
	for _, p := range s.pending {
		if p.ClientID == clientID {
			cp := *p
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *MemoryStore) ExpireDue(_ context.Context, clientID string, now int64) ([]*PendingAction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*PendingAction{}
	for _, p := range s.pending {
		if p.ClientID == clientID && p.ExpiresAt > 0 && p.ExpiresAt <= now && !p.RolledBack {
			p.RolledBack = true
			cp := *p
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *MemoryStore) MarkRolledBack(_ context.Context, actionID, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pending[actionID]; ok && p.ClientID == clientID {
		p.RolledBack = true
	}
	return nil
}

func cloneIncident(inc *Incident) *Incident {
	if inc == nil {
		return nil
	}
	cp := *inc
	cp.Stages = append([]string(nil), inc.Stages...)
	cp.TTPs = append([]string(nil), inc.TTPs...)
	cp.EventIDs = append([]string(nil), inc.EventIDs...)
	cp.DecisionIDs = append([]string(nil), inc.DecisionIDs...)
	cp.TITags = append([]string(nil), inc.TITags...)
	cp.TIIndicators = append([]string(nil), inc.TIIndicators...)
	return &cp
}

// normalizeIncident preenche defaults de ingestão (status inicial, labels,
// timestamps) — partilhado entre stores para semântica única.
func normalizeIncident(inc *Incident) {
	if inc.Status == "" {
		inc.Status = "open"
	}
	inc.SeverityLabel = SeverityLabel(inc.Severity)
	if inc.CreatedAtMs == 0 {
		inc.CreatedAtMs = nowMs()
	}
	if inc.UpdatedAtMs == 0 {
		inc.UpdatedAtMs = inc.CreatedAtMs
	}
}

func incidentMatches(inc *Incident, f IncidentFilter) bool {
	if f.Severity != nil && inc.Severity != *f.Severity {
		return false
	}
	if f.Stage != "" {
		found := inc.AttackStage == f.Stage
		for _, st := range inc.Stages {
			if st == f.Stage {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if f.Status != "" && inc.Status != f.Status {
		return false
	}
	if f.SinceMs > 0 && inc.LastSeenMs < f.SinceMs {
		return false
	}
	if f.UntilMs > 0 && inc.LastSeenMs > f.UntilMs {
		return false
	}
	return true
}

func (s *MemoryStore) PutIncident(_ context.Context, inc *Incident) (*Incident, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.incidents[inc.ClientID] == nil {
		s.incidents[inc.ClientID] = map[string]*Incident{}
	}
	cp := cloneIncident(inc)
	normalizeIncident(cp)
	if old, ok := s.incidents[inc.ClientID][inc.ID]; ok {
		// Reingestão: preserva triagem SOC e criação original.
		cp.Status = old.Status
		cp.CreatedAtMs = old.CreatedAtMs
	}
	s.incidents[inc.ClientID][inc.ID] = cp
	return cloneIncident(cp), nil
}

func (s *MemoryStore) Incidents(_ context.Context, clientID string, f IncidentFilter) ([]*Incident, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*Incident{}
	for _, inc := range s.incidents[clientID] {
		if incidentMatches(inc, f) {
			out = append(out, cloneIncident(inc))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].LastSeenMs != out[j].LastSeenMs {
			return out[i].LastSeenMs > out[j].LastSeenMs
		}
		return out[i].ID < out[j].ID
	})
	total := len(out)
	if f.Offset > 0 {
		if f.Offset >= len(out) {
			return []*Incident{}, total, nil
		}
		out = out[f.Offset:]
	}
	if f.Limit > 0 && f.Limit < len(out) {
		out = out[:f.Limit]
	}
	return out, total, nil
}

func (s *MemoryStore) Incident(_ context.Context, clientID, id string) (*Incident, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.incidents[clientID][id]
	if !ok {
		return nil, false, nil
	}
	return cloneIncident(inc), true, nil
}

func (s *MemoryStore) UpdateIncidentStatus(_ context.Context, clientID, id, status string) (*Incident, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc, ok := s.incidents[clientID][id]
	if !ok {
		return nil, false, nil
	}
	inc.Status = status
	inc.UpdatedAtMs = nowMs()
	return cloneIncident(inc), true, nil
}

// --- Prompt 12: onboarding comercial + licenciamento -----------------------

var ErrTenantExists = fmt.Errorf("tenant já existe")

func (s *MemoryStore) CreateTenant(_ context.Context, t Tenant) error {
	id := strings.TrimSpace(t.ClientID)
	if id == "" {
		return fmt.Errorf("client_id obrigatório")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[id]; ok {
		return ErrTenantExists
	}
	if t.CreatedAtMs == 0 {
		t.CreatedAtMs = nowMs()
	}
	t.ClientID = id
	s.tenants[id] = t
	return nil
}

func (s *MemoryStore) Tenant(_ context.Context, clientID string) (Tenant, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[clientID]
	return t, ok, nil
}

func (s *MemoryStore) UpsertTenantPlan(_ context.Context, p TenantPlanDTO) error {
	if strings.TrimSpace(p.ClientID) == "" {
		return fmt.Errorf("client_id obrigatório")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.UpdatedAtMs == 0 {
		p.UpdatedAtMs = nowMs()
	}
	s.plans[p.ClientID] = p
	return nil
}

func (s *MemoryStore) TenantPlan(_ context.Context, clientID string) (TenantPlanDTO, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.plans[clientID]
	return p, ok, nil
}
