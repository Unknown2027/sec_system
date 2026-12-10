package httpapi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/coreclient"
	corepb "github.com/fcf/api/internal/corepb"
	"github.com/fcf/api/internal/forensics"
	"github.com/fcf/api/internal/legal"
	"github.com/fcf/api/internal/policy"
	"github.com/fcf/api/internal/store"
)

// Config: segredos apenas via ambiente (zero hardcoded). Sem JWT secret ou
// sem chave de assinatura, os controlos correspondentes falham fechados.
type Config struct {
	JWTSecret         []byte
	LegalPub          []byte // ed25519.PublicKey
	LegalPriv         []byte // ed25519.PrivateKey (para emitir token legal)
	CoreHMACKey       []byte // FCF_DECISION_HMAC_KEY (derivação do token do Core)
	Core              coreclient.Client
	ForensicsDir      string // audit sink do Core (JSONL); vazio => sem casos Core
	ForensicsStoreDir string // store Rust fcf-forensics (FCF_FORENSICS_STORE); vazio => auto-deteção em ForensicsDir
	ActionTTLDefault  time.Duration
	// CORSOrigins: origens exatas permitidas para o browser (dashboard).
	// Vazio => CORS desativado (fail-closed para cross-origin).
	CORSOrigins []string
}

type Server struct {
	cfg Config
	st  *store.Store
}

func New(cfg Config) *Server {
	if cfg.Core == nil {
		cfg.Core = coreclient.Offline{}
	}
	if cfg.ActionTTLDefault == 0 {
		cfg.ActionTTLDefault = 15 * time.Minute
	}
	return &Server{cfg: cfg, st: store.New()}
}
func (s *Server) Store() *store.Store { return s.st }

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func errJSON(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
func newID(prefix string) string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
func (s *Server) identity(r *http.Request) (auth.Identity, error) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return auth.Identity{}, auth.ErrInvalidToken
	}
	return auth.ParseAndVerify(s.cfg.JWTSecret, strings.TrimSpace(strings.TrimPrefix(h, "Bearer ")))
}

// tenantOnly: identidade autenticada cujo client_id == tenant pedido.
func (s *Server) tenant(id auth.Identity, want string) error {
	if want != "" && want != id.ClientID {
		return fmt.Errorf("acesso negado: tenant %q não pertence ao utilizador %q", want, id.ClientID)
	}
	return nil
}
func wantTenant(r *http.Request, id auth.Identity) string {
	if v := strings.TrimSpace(r.URL.Query().Get("client_id")); v != "" {
		return v
	}
	if v := strings.TrimSpace(r.Header.Get("X-Client-Id")); v != "" {
		return v
	}
	return id.ClientID
}
func (s *Server) audit(id auth.Identity, action, detail string) {
	s.st.Audit(id.Subject, id.ClientID, action, detail)
}

// maxBodyBytes limita cada pedido JSON (defesa contra abuso/DoS num control
// plane interno; payloads legítimos são pequenos — actions/tokens/approvals).
const maxBodyBytes = 1 << 20 // 1 MiB

func decode(r *http.Request, v any) error {
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(nil, r.Body, maxBodyBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// Um único objeto JSON por pedido: qualquer conteúdo extra é erro.
	if dec.More() {
		return fmt.Errorf("payload JSON com conteúdo extra após o objeto")
	}
	return nil
}

// forbid escreve 403 e regista a tentativa na auditoria.
func (s *Server) forbid(w http.ResponseWriter, id auth.Identity, action string, err error) {
	s.audit(id, action+"_denied", err.Error())
	errJSON(w, http.StatusForbidden, err.Error())
}
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /api/v1/posture", s.handleGetPosture)
	mux.HandleFunc("PUT /api/v1/posture", s.handlePutPosture)
	mux.HandleFunc("GET /api/v1/optins", s.handleGetOptins)
	mux.HandleFunc("PUT /api/v1/optins/{module}", s.handlePutOptin)
	mux.HandleFunc("GET /api/v1/flags/feature_flags", s.handleFeatureFlags)
	mux.HandleFunc("GET /api/v1/protected-assets", s.handleListProtected)
	mux.HandleFunc("POST /api/v1/protected-assets", s.handleAddProtected)
	mux.HandleFunc("DELETE /api/v1/protected-assets", s.handleDeleteProtected)
	mux.HandleFunc("GET /api/v1/canaries", s.handleListCanaries)
	mux.HandleFunc("POST /api/v1/canaries", s.handleCreateCanary)
	mux.HandleFunc("DELETE /api/v1/canaries/{id}", s.handleDeleteCanary)
	mux.HandleFunc("POST /api/v1/policy/evaluate", s.handleEvaluate)
	mux.HandleFunc("POST /api/v1/approvals", s.handleCreateApproval)
	mux.HandleFunc("POST /api/v1/legal/tokens", s.handleIssueLegalToken)
	mux.HandleFunc("POST /api/v1/actions", s.handleAction)
	mux.HandleFunc("GET /api/v1/actions/pending", s.handlePendingActions)
	mux.HandleFunc("POST /api/v1/kill-switch", s.handleKillSwitch)
	mux.HandleFunc("GET /api/v1/forensics/cases", s.handleForensicCases)
	mux.HandleFunc("GET /api/v1/forensics/verify-chain", s.handleForensicVerify)
	mux.HandleFunc("POST /api/v1/forensics/export", s.handleForensicExport)
	mux.HandleFunc("GET /api/v1/audit", s.handleAudit)
	return s.cors(mux)
}

// cors aplica CORS apenas às origens configuradas (lista exata; sem
// curinga). Sem origens configuradas, CORS fica desativado.
func (s *Server) cors(next http.Handler) http.Handler {
	allowed := map[string]bool{}
	for _, o := range s.cfg.CORSOrigins {
		o = strings.TrimSpace(o)
		if o != "" {
			allowed[o] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" || !allowed[origin] {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Add("Vary", "Origin")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Client-Id")
		w.Header().Set("Access-Control-Max-Age", "600")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// --- Autenticação + RBAC por endpoint (papéis exatos, sem herança) --------
// posture GET: qualquer papel autenticado do tenant.
// posture PUT / optins PUT / protected POST+DELETE / canaries POST+DELETE:
//   admin (e soc_analyst apenas para posture/optins/canaries).
// approvals POST: soc_analyst|legal_approver. legal tokens POST: legal_approver|admin.
// actions POST: incident_responder|soc_analyst|admin (+legal gate p/ externas).
// forensics: forensic_investigator|admin com MFA.

func (s *Server) auth(r *http.Request) (auth.Identity, bool) {
	id, err := s.identity(r)
	if err != nil {
		return auth.Identity{}, false
	}
	return id, true
}
func (s *Server) need(w http.ResponseWriter, r *http.Request, roles ...auth.Role) (auth.Identity, bool) {
	id, ok := s.auth(r)
	if !ok {
		errJSON(w, 401, "não autenticado (JWT inválido/ausente)")
		return id, false
	}
	for _, want := range roles {
		if id.HasRole(want) {
			return id, true
		}
	}
	s.forbid(w, id, "rbac", fmt.Errorf("papel %q não autorizado", id.Role))
	return id, false
}
func (s *Server) handleGetPosture(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "posture_cross_tenant", err)
		return
	}
	writeJSON(w, 200, s.st.Posture(t))
}
func (s *Server) handlePutPosture(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	var body struct {
		ClientID        string `json:"client_id"`
		AutomationLevel string `json:"automation_level"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "posture_cross_tenant", err)
		return
	}
	if err := s.st.SetPosture(t, body.AutomationLevel); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	s.audit(id, "posture_update", "automation="+body.AutomationLevel)
	writeJSON(w, 200, s.st.Posture(t))
}
func (s *Server) handleGetOptins(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "optins_cross_tenant", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "optins": s.st.OptIns(t)})
}
func (s *Server) handlePutOptin(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	module := r.PathValue("module")
	var body struct {
		ClientID         string `json:"client_id"`
		Enabled          bool   `json:"enabled"`
		ConsentRecordRef string `json:"consent_record_ref"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "optin_cross_tenant", err)
		return
	}
	o := store.OptIn{Enabled: body.Enabled, ConsentRecordRef: body.ConsentRecordRef}
	if err := s.st.SetOptIn(t, module, o); err != nil {
		errJSON(w, 400, err.Error())
		return
	}
	s.audit(id, "optin_update", fmt.Sprintf("%s enabled=%v consent=%s", module, o.Enabled, o.ConsentRecordRef))
	writeJSON(w, 200, map[string]any{"client_id": t, "module": module, "optin": o})
}
func (s *Server) handleFeatureFlags(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "flags_cross_tenant", err)
		return
	}
	opt := s.st.OptIns(t)
	mk := func(o store.OptIn) map[string]any {
		m := map[string]any{"enabled": o.Enabled}
		if o.ConsentRecordRef != "" {
			m["consent_record_ref"] = o.ConsentRecordRef
		}
		return m
	}
	writeJSON(w, 200, map[string]any{
		"version": "1", "client_id": t,
		"monitoring":       map[string]any{"ueba": mk(opt["ueba"]), "dlp": mk(opt["dlp"]), "network_traffic": mk(opt["network_traffic"])},
		"containment":      map[string]any{"protected_assets": s.st.ProtectedAssets(t)},
		"automation_level": s.st.Posture(t).AutomationLevel,
	})
}

// --- Ativos protegidos e canaries ------------------------------------------

func (s *Server) handleListProtected(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "protected_cross_tenant", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "protected_assets": s.st.ProtectedAssets(t)})
}
func (s *Server) handleAddProtected(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID string `json:"client_id"`
		Asset    string `json:"asset"`
	}
	if err := decode(r, &body); err != nil || strings.TrimSpace(body.Asset) == "" {
		errJSON(w, 400, "asset obrigatório")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "protected_cross_tenant", err)
		return
	}
	s.st.AddProtected(t, body.Asset)
	s.audit(id, "protected_asset_add", body.Asset)
	writeJSON(w, 200, map[string]any{"client_id": t, "protected_assets": s.st.ProtectedAssets(t)})
}
func (s *Server) handleDeleteProtected(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin)
	if !ok {
		return
	}
	asset := strings.TrimSpace(r.URL.Query().Get("asset"))
	if asset == "" {
		errJSON(w, 400, "asset obrigatório (query ?asset=)")
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "protected_cross_tenant", err)
		return
	}
	s.st.RemoveProtected(t, asset)
	s.audit(id, "protected_asset_remove", asset)
	writeJSON(w, 200, map[string]any{"client_id": t, "protected_assets": s.st.ProtectedAssets(t)})
}
func (s *Server) handleListCanaries(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "canary_cross_tenant", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "canaries": s.st.Canaries(t)})
}
func (s *Server) handleCreateCanary(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	var body struct {
		ClientID string `json:"client_id"`
		Kind     string `json:"kind"`
		Target   string `json:"target"`
		Active   *bool  `json:"active"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "canary_cross_tenant", err)
		return
	}
	kind := strings.TrimSpace(body.Kind)
	if kind == "" {
		kind = "canary"
	}
	active := true
	if body.Active != nil {
		active = *body.Active
	}
	c := s.st.AddCanary(store.Canary{ID: newID("can-"), ClientID: t, Kind: kind, Target: body.Target, Active: active})
	s.audit(id, "canary_create", c.ID+" kind="+kind+" target="+body.Target)
	writeJSON(w, 201, c)
}
func (s *Server) handleDeleteCanary(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleSOCAnalyst)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "canary_cross_tenant", err)
		return
	}
	if !s.st.RemoveCanary(t, r.PathValue("id")) {
		errJSON(w, 404, "canary não encontrado neste tenant")
		return
	}
	s.audit(id, "canary_delete", r.PathValue("id"))
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

// --- Policy Engine ----------------------------------------------------------

func (s *Server) handleEvaluate(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID    string        `json:"client_id"`
		Target      string        `json:"target"`
		CanaryTouch bool          `json:"canary_touch"`
		MLScore     float64       `json:"ml_score"`
		Severity    int           `json:"severity"`
		Kind        string        `json:"kind"`
		Rules       []policy.Rule `json:"rules,omitempty"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "policy_cross_tenant", err)
		return
	}
	rules := body.Rules
	if len(rules) == 0 {
		rules = []policy.Rule{policy.DefaultRule()}
	}
	facts := policy.Facts{ClientID: t, Target: body.Target, CanaryTouch: body.CanaryTouch, MLScore: body.MLScore, Severity: body.Severity, Kind: body.Kind}
	plan := policy.Evaluate(rules, facts, s.st.Posture(t).AutomationLevel, s.st.IsProtected(t, body.Target))
	s.audit(id, "policy_evaluate", fmt.Sprintf("rule=%s actions=%v observe=%v", plan.MatchedRuleID, plan.Actions, plan.ObserveOnly))
	writeJSON(w, 200, plan)
}

// --- Gate Jurídico: aprovações (4 olhos), tokens legais, ações, kill-switch -

func (s *Server) handleCreateApproval(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleSOCAnalyst, auth.RoleLegalApprover)
	if !ok {
		return
	}
	var body struct {
		ClientID   string   `json:"client_id"`
		ActionType string   `json:"action_type"`
		Target     string   `json:"target"`
		CaseID     string   `json:"case_id"`
		Approvers  []string `json:"approvers"` // subjects (2º aprovador informado pelo chamador)
		Roles      []string `json:"roles"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "approval_cross_tenant", err)
		return
	}
	// Regra de 4 olhos: o chamador + pelo menos um aprovador DISTINTO,
	// ambos com papel soc_analyst/legal_approver (declarado e validado).
	subj := map[string]bool{}
	roles := map[string]bool{}
	for i, a := range body.Approvers {
		a = strings.TrimSpace(a)
		if a == "" || a == id.Subject {
			continue
		}
		subj[a] = true
		if i < len(body.Roles) {
			roles[strings.TrimSpace(body.Roles[i])] = true
		}
	}
	validRole := roles["soc_analyst"] || roles["legal_approver"]
	hasDistinct := len(subj) > 0
	if !hasDistinct || !validRole {
		errJSON(w, 400, "regra de 4 olhos: exige 2 aprovadores distintos com papel soc_analyst/legal_approver")
		s.audit(id, "approval_rejected", "4-olhos não satisfeito")
		return
	}
	var approvers []string
	for a := range subj {
		approvers = append(approvers, a)
	}
	allRoles := []string{string(id.Role)}
	for role := range roles {
		allRoles = append(allRoles, role)
	}
	ap := &store.Approval{
		ID: newID("appr-"), ClientID: t, ActionType: strings.TrimSpace(body.ActionType),
		Target: strings.TrimSpace(body.Target), CaseID: strings.TrimSpace(body.CaseID),
		Approvers: approvers, Roles: allRoles, CreatedAt: time.Now().UnixMilli(),
	}
	// Guarda também o chamador na lista pública apenas como evidência do par.
	ap.Approvers = append([]string{id.Subject}, approvers...)
	s.st.PutApproval(ap)
	s.audit(id, "approval_create", ap.ID+" "+ap.ActionType+" -> "+ap.Target)
	writeJSON(w, 201, ap)
}
func (s *Server) handleIssueLegalToken(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID       string   `json:"client_id"`
		CaseID         string   `json:"case_id"`
		Jurisdiction   string   `json:"jurisdiction"`
		Techniques     []string `json:"techniques"`
		ScopeAllowlist []string `json:"scope_allowlist"`
		NotBeforeMs    int64    `json:"not_before_ms"`
		ExpiresAtMs    int64    `json:"expires_at_ms"`
		ApprovalID     string   `json:"approval_id"`
		TTLSeconds     int64    `json:"ttl_seconds"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "legal_token_cross_tenant", err)
		return
	}
	if len(s.cfg.LegalPriv) == 0 {
		errJSON(w, 503, "FCF_LEGAL_ED25519_SEED nao configurado (fail-closed)")
		return
	}
	if len(body.ScopeAllowlist) == 0 {
		errJSON(w, 400, "scope_allowlist estrita obrigatória (IPs/CIDRs)")
		return
	}
	for _, e := range body.ScopeAllowlist {
		if !legal.ValidateScopeEntry(e) {
			errJSON(w, 400, "scope_allowlist com entrada inválida: "+e)
			return
		}
	}
	if len(body.Techniques) == 0 {
		errJSON(w, 400, "techniques: pelo menos uma técnica permitida")
		return
	}
	exp := body.ExpiresAtMs
	if exp == 0 {
		ttl := body.TTLSeconds
		if ttl <= 0 {
			ttl = 3600
		}
		exp = time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()
	}
	nb := body.NotBeforeMs
	if nb == 0 {
		nb = time.Now().UnixMilli()
	}
	if exp <= nb {
		errJSON(w, 400, "janela inválida: expires_at deve ser posterior a not_before")
		return
	}
	claims := legal.Claims{
		TokenID: newID("ltok-"), CaseID: body.CaseID, ClientID: t,
		Jurisdiction: body.Jurisdiction, Techniques: body.Techniques,
		ScopeAllowlist: body.ScopeAllowlist, NotBeforeMs: nb, ExpiresAtMs: exp,
		IssuedBy: id.Subject, ApprovalID: body.ApprovalID,
	}
	tok, err := legal.Issue(s.cfg.LegalPriv, claims)
	if err != nil {
		errJSON(w, 503, err.Error())
		return
	}
	s.st.PutToken(&store.LegalTokenRecord{TokenID: claims.TokenID, ClientID: t, CaseID: body.CaseID, IssuedAtMs: nb, ExpiresAtMs: exp})
	s.audit(id, "legal_token_issue", fmt.Sprintf("token=%s caso=%s jurisdicao=%s", claims.TokenID, body.CaseID, body.Jurisdiction))
	writeJSON(w, 201, map[string]any{"token": tok, "claims": claims})
}

func (s *Server) handleAction(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleIncidentResponder, auth.RoleSOCAnalyst, auth.RoleAdmin)
	if !ok {
		return
	}
	var body struct {
		ClientID        string            `json:"client_id"`
		DecisionID      string            `json:"decision_id"`
		CaseID          string            `json:"case_id"`
		ActionType      string            `json:"action_type"`
		Target          string            `json:"target"`
		Params          map[string]string `json:"params,omitempty"`
		LegalToken      string            `json:"legal_token,omitempty"`
		ApprovalID      string            `json:"approval_id,omitempty"`
		TTLSeconds      int64             `json:"ttl_seconds,omitempty"`
		CaptureForensic bool              `json:"capture_forensic,omitempty"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "action_cross_tenant", err)
		return
	}
	actionType := strings.TrimSpace(body.ActionType)
	target := strings.TrimSpace(body.Target)
	if actionType == "" || target == "" {
		errJSON(w, 400, "action_type e target obrigatórios")
		return
	}
	if policy.ProtectionSensitive[actionType] && s.st.IsProtected(t, target) {
		s.audit(id, "action_blocked_protected", actionType+" -> "+target)
		errJSON(w, 403, "ativo crítico protegido: ação recusada")
		return
	}
	level := s.st.Posture(t).AutomationLevel
	if level == "observe" {
		s.audit(id, "action_observe_only", actionType+" -> "+target)
		writeJSON(w, 200, map[string]any{"status": "observe_only", "action_type": actionType, "target": target})
		return
	}
	var caseID string
	var expiresAtMs int64
	if legal.RequiresLegalGate(actionType) {
		if strings.TrimSpace(body.LegalToken) == "" {
			s.audit(id, "legal_gate_denied", "token legal ausente para "+actionType)
			errJSON(w, 403, "Gate Jurídico: token de autorização legal obrigatório")
			return
		}
		claims, err := legal.Verify(s.cfg.LegalPub, body.LegalToken, t, time.Now())
		if err != nil {
			s.audit(id, "legal_gate_denied", err.Error())
			errJSON(w, 403, "Gate Jurídico: "+err.Error())
			return
		}
		if s.st.TokenRevoked(claims.TokenID) {
			s.audit(id, "legal_gate_denied", "token revogado")
			errJSON(w, 403, "Gate Jurídico: token revogado")
			return
		}
		if !claims.TechniqueAllowed(actionType) {
			s.audit(id, "legal_gate_denied", "técnica não permitida: "+actionType)
			errJSON(w, 403, "Gate Jurídico: técnica não autorizada neste token")
			return
		}
		if !legal.InScope(claims.ScopeAllowlist, target) {
			s.audit(id, "legal_gate_denied", "alvo fora do scope_allowlist: "+target)
			errJSON(w, 403, "Gate Jurídico: alvo fora do scope_allowlist")
			return
		}
		ap, found := s.st.FindApproval(t, actionType, target, claims.CaseID)
		if body.ApprovalID != "" {
			ap, found = s.st.Approval(body.ApprovalID, t)
			if found && (ap.ActionType != actionType || ap.Target != target) {
				found = false
			}
		}
		if !found || len(ap.Approvers) < 2 {
			s.audit(id, "legal_gate_denied", "aprovação dupla (4 olhos) ausente/insuficiente")
			errJSON(w, 403, "Gate Jurídico: aprovação dupla (4 olhos) obrigatória")
			return
		}
		caseID = claims.CaseID
		expiresAtMs = claims.ExpiresAtMs
	}
	if level == "dry_run" {
		s.audit(id, "action_dry_run_recorded", actionType+" -> "+target)
		writeJSON(w, 200, map[string]any{"status": "dry_run_recorded", "action_type": actionType, "target": target, "case_id": caseID})
		return
	}
	s.dispatchAction(w, r, id, t, body.DecisionID, actionType, target, body.Params, caseID, expiresAtMs, body.TTLSeconds, body.CaptureForensic)
}

func (s *Server) dispatchAction(w http.ResponseWriter, r *http.Request, id auth.Identity, t, decisionID, actionType, target string, params map[string]string, caseID string, expiresAtMs, ttlSeconds int64, captureForensic bool) {
	ttl := ttlSeconds
	if ttl <= 0 {
		ttl = int64(s.cfg.ActionTTLDefault.Seconds())
	}
	if expiresAtMs == 0 {
		expiresAtMs = time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()
	}
	dispatch := func(at, tgt string) (*corepb.ActionPlanResult, error) {
		req := &corepb.ContainmentActionRequest{
			DecisionId: decisionID, ActionType: at, Target: tgt, Params: params, ClientId: t,
		}
		if legal.RequiresLegalGate(at) {
			if len(s.cfg.CoreHMACKey) == 0 {
				return nil, fmt.Errorf("FCF_DECISION_HMAC_KEY nao configurada (fail-closed)")
			}
			ct, err := legal.CoreToken(s.cfg.CoreHMACKey, caseID, at, tgt, expiresAtMs)
			if err != nil {
				return nil, err
			}
			req.LegalAuthorizationToken = ct
			req.ScopeAllowlist = []string{tgt}
			req.RollbackPlan = "kill-switch: revogar token legal e RollbackAction(case_id)"
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		return s.cfg.Core.RequestContainmentAction(ctx, req)
	}
	res, err := dispatch(actionType, target)
	if err != nil {
		s.audit(id, "action_dispatch_error", err.Error())
		errJSON(w, 502, "fcf-core: "+err.Error())
		return
	}
	if res.GetStatus() == "rejected" {
		s.audit(id, "action_rejected_by_core", res.GetReversibilityPlan())
		errJSON(w, 403, "fcf-core rejeitou: "+res.GetReversibilityPlan())
		return
	}
	expMs := time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()
	s.st.PutPending(&store.PendingAction{
		ActionID: res.GetActionId(), ClientID: t, DecisionID: decisionID,
		CaseID: caseID, ActionType: actionType, Target: target, ExpiresAt: expMs,
	})
	s.audit(id, "action_dispatched", fmt.Sprintf("%s -> %s action_id=%s", actionType, target, res.GetActionId()))
	if captureForensic && actionType != "capture_forensic_snapshot" && !s.st.IsProtected(t, target) {
		if fres, ferr := dispatch("capture_forensic_snapshot", target); ferr == nil {
			s.st.PutPending(&store.PendingAction{
				ActionID: fres.GetActionId(), ClientID: t, DecisionID: decisionID,
				ActionType: "capture_forensic_snapshot", Target: target, ExpiresAt: expMs,
			})
			s.audit(id, "forensic_snapshot_dispatched", fres.GetActionId()+" ref="+fres.GetForensicRef())
		}
	}
	writeJSON(w, 200, map[string]any{
		"status": res.GetStatus(), "action_id": res.GetActionId(), "case_id": caseID,
		"forensic_ref": res.GetForensicRef(), "reversible": res.GetReversible(),
		"expires_at_ms": expMs,
	})
}

// handlePendingActions: Ledger de Reversibilidade (ações registadas no
// Core com TTL), sempre filtrado pelo tenant do JWT.
func (s *Server) handlePendingActions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleViewer, auth.RoleSOCAnalyst, auth.RoleIncidentResponder, auth.RoleForensicInvestigator, auth.RoleLegalApprover, auth.RoleAdmin)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "ledger_cross_tenant", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "actions": s.st.Pending(t)})
}
func (s *Server) handleKillSwitch(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleIncidentResponder, auth.RoleLegalApprover)
	if !ok {
		return
	}
	var body struct {
		ClientID   string `json:"client_id"`
		TokenID    string `json:"token_id"`
		CaseID     string `json:"case_id"`
		ActionID   string `json:"action_id"`
		DecisionID string `json:"decision_id"`
		Reason     string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "killswitch_cross_tenant", err)
		return
	}
	reason := body.Reason
	if reason == "" {
		reason = "kill-switch via Control Plane"
	}
	revoked := 0
	if body.TokenID != "" {
		if s.st.RevokeToken(body.TokenID) {
			revoked++
		}
	}
	if body.CaseID != "" {
		revoked += s.st.RevokeByCase(t, body.CaseID)
	}
	s.audit(id, "kill_switch", fmt.Sprintf("tokens_revogados=%d case=%s action=%s decision=%s motivo=%s", revoked, body.CaseID, body.ActionID, body.DecisionID, reason))
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	rb, err := s.cfg.Core.RollbackAction(ctx, &corepb.RollbackRequest{
		ActionId: body.ActionID, DecisionId: body.DecisionID, CaseId: body.CaseID, ClientId: t, Reason: reason,
	})
	if err != nil {
		// Token já revogado localmente; rollback no Core indisponível.
		writeJSON(w, 200, map[string]any{
			"status": "revoked_local_core_unavailable", "tokens_revoked": revoked,
			"core_error": err.Error(),
		})
		return
	}
	if body.ActionID != "" {
		s.st.MarkRolledBack(body.ActionID, t)
	}
	writeJSON(w, 200, map[string]any{
		"status": rb.GetStatus(), "rolled_back": rb.GetRolledBack(),
		"action_ids": rb.GetActionIds(), "tokens_revoked": revoked, "detail": rb.GetDetail(),
	})
}

// --- Forensics + auditoria ---------------------------------------------------

func (s *Server) forensicGate(w http.ResponseWriter, r *http.Request) (auth.Identity, string, bool) {
	id, ok := s.need(w, r, auth.RoleForensicInvestigator, auth.RoleAdmin)
	if !ok {
		return id, "", false
	}
	if id.Role == auth.RoleAdmin && !id.MFA {
		s.forbid(w, id, "forensics_admin_mfa", fmt.Errorf("admin exige MFA para endpoints forenses"))
		return id, "", false
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "forensics_cross_tenant", err)
		return id, "", false
	}
	return id, t, true
}

// forensicsSource resolve a origem forense: store Rust (FCF_FORENSICS_STORE)
// tem precedência sobre o audit sink do Core (FCF_FORENSICS_DIR).
func (s *Server) forensicsSource() forensics.Source {
	return forensics.Source{StoreDir: s.cfg.ForensicsStoreDir, CoreDir: s.cfg.ForensicsDir}
}

func (s *Server) handleForensicCases(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.forensicGate(w, r)
	if !ok {
		return
	}
	cases, err := forensics.ListCases(s.forensicsSource(), t)
	if err != nil {
		errJSON(w, 500, err.Error())
		return
	}
	s.audit(id, "forensics_list", fmt.Sprintf("%d casos", len(cases)))
	writeJSON(w, 200, map[string]any{"client_id": t, "cases": cases})
}
func (s *Server) handleForensicVerify(w http.ResponseWriter, r *http.Request) {
	id, t, ok := s.forensicGate(w, r)
	if !ok {
		return
	}
	res, err := forensics.VerifyChainOfCustody(s.forensicsSource(), t)
	if err != nil {
		errJSON(w, 500, err.Error())
		return
	}
	s.audit(id, "forensics_verify_chain", res.Source+" "+res.Detail)
	writeJSON(w, 200, res)
}
func (s *Server) handleForensicExport(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleForensicInvestigator, auth.RoleAdmin)
	if !ok {
		return
	}
	if id.Role == auth.RoleAdmin && !id.MFA {
		s.forbid(w, id, "forensics_admin_mfa", fmt.Errorf("admin exige MFA para exportar evidências"))
		return
	}
	var body struct {
		ClientID string `json:"client_id"`
		Reason   string `json:"reason"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	t := body.ClientID
	if t == "" {
		t = id.ClientID
	}
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "forensics_cross_tenant", err)
		return
	}
	if strings.TrimSpace(body.Reason) == "" {
		errJSON(w, 400, "motivo da exportação obrigatório (registo de auditoria)")
		return
	}
	bundle, err := forensics.BuildBundle(s.forensicsSource(), t)
	if err != nil {
		errJSON(w, 500, err.Error())
		return
	}
	// Quem exportou e porquê: registo imutável antes de devolver o bundle.
	s.audit(id, "forensics_export", fmt.Sprintf("bundle=%s casos=%d motivo=%s", bundle.BundleHash, len(bundle.Cases), body.Reason))
	writeJSON(w, 200, bundle)
}
func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	id, ok := s.need(w, r, auth.RoleAdmin, auth.RoleForensicInvestigator)
	if !ok {
		return
	}
	t := wantTenant(r, id)
	if err := s.tenant(id, t); err != nil {
		s.forbid(w, id, "audit_cross_tenant", err)
		return
	}
	writeJSON(w, 200, map[string]any{"client_id": t, "entries": s.st.AuditLog(t)})
}

// ConfigFromEnv constrói a Config a partir do ambiente (zero hardcoded).
func ConfigFromEnv() Config {
	cfg := Config{
		JWTSecret:         []byte(strings.TrimSpace(os.Getenv("FCF_JWT_SECRET"))),
		ForensicsDir:      os.Getenv("FCF_FORENSICS_DIR"),
		ForensicsStoreDir: os.Getenv("FCF_FORENSICS_STORE"),
	}
	if v := strings.TrimSpace(os.Getenv("FCF_CORS_ORIGINS")); v != "" {
		for _, o := range strings.Split(v, ",") {
			cfg.CORSOrigins = append(cfg.CORSOrigins, strings.TrimSpace(o))
		}
	}
	if seed := strings.TrimSpace(os.Getenv("FCF_LEGAL_ED25519_SEED")); seed != "" {
		if pub, priv, err := auth.PublicKeyFromSeed(seed); err == nil {
			cfg.LegalPub = pub
			cfg.LegalPriv = priv
		}
	}
	cfg.CoreHMACKey = legal.CoreKeyFromEnv()
	if v := strings.TrimSpace(os.Getenv("FCF_ACTION_TTL_SECONDS")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			cfg.ActionTTLDefault = time.Duration(n) * time.Second
		}
	}
	return cfg
}

var _ = sha256.Size // sha256 usado via forensics/legal; mantido p/ extensões
