// Package store: estado em memória thread-safe, sempre chaveado por
// client_id (isolamento multi-tenant), com log de auditoria encadeado por
// hash (tamper-evidente). Sem persistência externa neste passo.
package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type OptIn struct {
	Enabled          bool   `json:"enabled"`
	ConsentRecordRef string `json:"consent_record_ref,omitempty"`
}
type Posture struct {
	ClientID        string `json:"client_id"`
	AutomationLevel string `json:"automation_level"` // observe|dry_run|auto_contain
}
type Canary struct {
	ID        string `json:"id"`
	ClientID  string `json:"client_id"`
	Kind      string `json:"kind"`
	Target    string `json:"target"`
	Active    bool   `json:"active"`
	CreatedAt int64  `json:"created_at_ms"`
}
type Approval struct {
	ID         string   `json:"id"`
	ClientID   string   `json:"client_id"`
	ActionType string   `json:"action_type"`
	Target     string   `json:"target"`
	CaseID     string   `json:"case_id,omitempty"`
	Approvers  []string `json:"approvers"`
	Roles      []string `json:"approver_roles"`
	CreatedAt  int64    `json:"created_at_ms"`
}
type LegalTokenRecord struct {
	TokenID     string `json:"token_id"`
	ClientID    string `json:"client_id"`
	CaseID      string `json:"case_id"`
	Revoked     bool   `json:"revoked"`
	IssuedAtMs  int64  `json:"issued_at_ms"`
	ExpiresAtMs int64  `json:"expires_at_ms"`
}
type PendingAction struct {
	ActionID   string `json:"action_id"`
	ClientID   string `json:"client_id"`
	DecisionID string `json:"decision_id"`
	CaseID     string `json:"case_id,omitempty"`
	ActionType string `json:"action_type"`
	Target     string `json:"target"`
	ExpiresAt  int64  `json:"expires_at_ms"`
	RolledBack bool   `json:"rolled_back"`
}
type AuditEntry struct {
	Seq         int64  `json:"seq"`
	TimestampMs int64  `json:"timestamp_ms"`
	Actor       string `json:"actor"`
	ClientID    string `json:"client_id"`
	Action      string `json:"action"`
	Detail      string `json:"detail"`
	PrevHash    string `json:"prev_hash"`
	Hash        string `json:"hash"`
}

var ValidModules = map[string]bool{"ueba": true, "dlp": true, "network_traffic": true}
var ValidAutomation = map[string]bool{"observe": true, "dry_run": true, "auto_contain": true}

func ConsentValid(ref string) bool {
	t := strings.TrimSpace(ref)
	return t != "" && !strings.EqualFold(t, "null")
}

type Store struct {
	mu        sync.Mutex
	posture   map[string]string
	optins    map[string]map[string]OptIn
	protected map[string]map[string]bool
	canaries  map[string]map[string]Canary
	approvals map[string]*Approval
	tokens    map[string]*LegalTokenRecord
	pending   map[string]*PendingAction
	audit     []AuditEntry
	seq       int64
}

func New() *Store {
	return &Store{
		posture: map[string]string{}, optins: map[string]map[string]OptIn{},
		protected: map[string]map[string]bool{}, canaries: map[string]map[string]Canary{},
		approvals: map[string]*Approval{}, tokens: map[string]*LegalTokenRecord{},
		pending: map[string]*PendingAction{},
	}
}
func nowMs() int64 { return time.Now().UnixMilli() }

func (s *Store) Audit(actor, clientID, action, detail string) AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := ""
	if len(s.audit) > 0 {
		prev = s.audit[len(s.audit)-1].Hash
	}
	s.seq++
	e := AuditEntry{Seq: s.seq, TimestampMs: nowMs(), Actor: actor, ClientID: clientID, Action: action, Detail: detail, PrevHash: prev}
	raw, _ := json.Marshal(e)
	sum := sha256.Sum256(raw)
	e.Hash = hex.EncodeToString(sum[:])
	s.audit = append(s.audit, e)
	return e
}
func (s *Store) AuditLog(clientID string) []AuditEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []AuditEntry{}
	for _, e := range s.audit {
		if clientID == "" || e.ClientID == clientID {
			out = append(out, e)
		}
	}
	return out
}
func (s *Store) SetPosture(clientID, level string) error {
	if !ValidAutomation[level] {
		return fmt.Errorf("automation_level inválido %q (observe|dry_run|auto_contain)", level)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.posture[clientID] = level
	return nil
}
func (s *Store) Posture(clientID string) Posture {
	s.mu.Lock()
	defer s.mu.Unlock()
	lvl := s.posture[clientID]
	if lvl == "" {
		lvl = "observe"
	}
	return Posture{ClientID: clientID, AutomationLevel: lvl}
}
func (s *Store) SetOptIn(clientID, module string, o OptIn) error {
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
func (s *Store) OptIns(clientID string) map[string]OptIn {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]OptIn{"ueba": {}, "dlp": {}, "network_traffic": {}}
	for k, v := range s.optins[clientID] {
		out[k] = v
	}
	return out
}

func (s *Store) AddProtected(clientID, asset string) {
	asset = strings.TrimSpace(asset)
	if asset == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.protected[clientID] == nil {
		s.protected[clientID] = map[string]bool{}
	}
	s.protected[clientID][strings.ToLower(asset)] = true
}
func (s *Store) RemoveProtected(clientID, asset string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.protected[clientID] == nil {
		return false
	}
	k := strings.ToLower(strings.TrimSpace(asset))
	_, ok := s.protected[clientID][k]
	delete(s.protected[clientID], k)
	return ok
}
func (s *Store) IsProtected(clientID, target string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.protected[clientID][strings.ToLower(strings.TrimSpace(target))]
}
func (s *Store) ProtectedAssets(clientID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []string{}
	for a := range s.protected[clientID] {
		out = append(out, a)
	}
	sort.Strings(out)
	return out
}
func (s *Store) AddCanary(c Canary) Canary {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canaries[c.ClientID] == nil {
		s.canaries[c.ClientID] = map[string]Canary{}
	}
	if c.CreatedAt == 0 {
		c.CreatedAt = nowMs()
	}
	s.canaries[c.ClientID][c.ID] = c
	return c
}
func (s *Store) Canaries(clientID string) []Canary {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Canary{}
	for _, c := range s.canaries[clientID] {
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func (s *Store) RemoveCanary(clientID, id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.canaries[clientID] == nil {
		return false
	}
	_, ok := s.canaries[clientID][id]
	delete(s.canaries[clientID], id)
	return ok
}
func (s *Store) PutApproval(a *Approval) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approvals[a.ID] = a
}
func (s *Store) Approval(id, clientID string) (*Approval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.approvals[id]
	if !ok || a.ClientID != clientID {
		return nil, false
	}
	cp := *a
	cp.Approvers = append([]string{}, a.Approvers...)
	cp.Roles = append([]string{}, a.Roles...)
	return &cp, true
}
func (s *Store) FindApproval(clientID, actionType, target, caseID string) (*Approval, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.approvals {
		if a.ClientID == clientID && a.ActionType == actionType && a.Target == target && (caseID == "" || a.CaseID == caseID) {
			cp := *a
			cp.Approvers = append([]string{}, a.Approvers...)
			cp.Roles = append([]string{}, a.Roles...)
			return &cp, true
		}
	}
	return nil, false
}
func (s *Store) PutToken(t *LegalTokenRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[t.TokenID] = t
}
func (s *Store) TokenRevoked(tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[tokenID]
	return !ok || t.Revoked
}
func (s *Store) RevokeToken(tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[tokenID]
	if !ok {
		return false
	}
	t.Revoked = true
	return true
}
func (s *Store) RevokeByCase(clientID, caseID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, t := range s.tokens {
		if t.ClientID == clientID && t.CaseID == caseID && !t.Revoked {
			t.Revoked = true
			n++
		}
	}
	return n
}
func (s *Store) PutPending(p *PendingAction) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending[p.ActionID] = p
}
func (s *Store) Pending(clientID string) []*PendingAction {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*PendingAction{}
	for _, p := range s.pending {
		if p.ClientID == clientID {
			cp := *p
			out = append(out, &cp)
		}
	}
	return out
}
func (s *Store) ExpireDue(clientID string, now int64) []*PendingAction {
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
	return out
}
func (s *Store) MarkRolledBack(actionID, clientID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.pending[actionID]; ok && p.ClientID == clientID {
		p.RolledBack = true
	}
}
