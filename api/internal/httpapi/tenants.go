package httpapi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/fcf/api/internal/auth"
	"github.com/fcf/api/internal/licensing"
	"github.com/fcf/api/internal/store"
)

// clientIDRe: identificador estável de tenant (slug seguro para JWT/DB).
var clientIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{2,63}$`)

// validateClientID valida o formato do novo client_id (onboarding).
func validateClientID(id string) bool {
	return clientIDRe.MatchString(strings.ToLower(strings.TrimSpace(id)))
}

// kmsRefFor gera a referência de chave dedicada do tenant (nunca material
// de chave): alias determinístico por tenant, auditável.
func kmsRefFor(clientID string) string {
	return "alias/fcf/" + clientID + "/kms"
}

// installCommandFor gera o comando de instalação do primeiro fcf-agent
// para o Dashboard/operador (Prompt 12 req. 1). Sem segredos embutidos.
func installCommandFor(clientID, coreEndpoint string) string {
	if strings.TrimSpace(coreEndpoint) == "" {
		coreEndpoint = "127.0.0.1:50051"
	}
	return fmt.Sprintf(
		"# 1) instalar o binário fcf-agent no endpoint\n"+
			"# 2) gerar config/agent.yaml com client_id=%s e core_endpoint=%s\n"+
			"export FCF_CLIENT_ID=%s FCF_CORE_ENDPOINT=%s\n"+
			"fcf-agent --config config/agent.yaml",
		clientID, coreEndpoint, clientID, coreEndpoint)
}

// resolvePlan devolve (plano, enforced). Sem registo e sem chave de
// licenciamento configurada => (nil,false): comportamento legado de dev
// preservado. Com chave pública ou plano registado => enforced=true.
func (s *Server) resolvePlan(clientID string) (*licensing.Plan, bool) {
	dto, found, err := s.st.TenantPlan(context.Background(), clientID)
	if err == nil && found {
		return dtoToPlan(dto), true
	}
	if len(s.cfg.LicensePub) > 0 {
		p := licensing.DefaultPlan(clientID)
		return &p, true
	}
	return nil, false
}

func dtoToPlan(d store.TenantPlanDTO) *licensing.Plan {
	return &licensing.Plan{
		ClientID: d.ClientID, Code: d.Code,
		MaxActiveAgents:    d.MaxActiveAgents,
		AuditRetentionDays: d.AuditRetentionDays, ForensicsRetentionDays: d.ForensicsRetentionDays,
		Modules: d.Modules, ExpiresAtMs: d.ExpiresAtMs,
		LicenseToken: d.LicenseToken, UpdatedAtMs: d.UpdatedAtMs,
	}
}

func planToDTO(p licensing.Plan) store.TenantPlanDTO {
	mods := p.Modules
	if mods == nil {
		mods = []string{}
	}
	return store.TenantPlanDTO{
		ClientID: p.ClientID, Code: p.Code,
		MaxActiveAgents:    p.MaxActiveAgents,
		AuditRetentionDays: p.AuditRetentionDays, ForensicsRetentionDays: p.ForensicsRetentionDays,
		Modules: mods, ExpiresAtMs: p.ExpiresAtMs, LicenseToken: p.LicenseToken,
	}
}

// handleCreateTenant: POST /api/v1/tenants — onboarding comercial.
// Exige admin+MFA do tenant "operador" e provisionamento habilitado
// (FCF_TENANT_PROVISIONING_ENABLED=1). Inicializa: política observe
// (INV-1/INV-5), referência KMS dedicada, utilizador admin inicial e
// plano standard + guia de instalação do primeiro agente.
func (s *Server) handleCreateTenant(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.TenantProvisioningEnabled {
		errJSON(w, http.StatusForbidden, "provisionamento de tenants desativado (FCF_TENANT_PROVISIONING_ENABLED=1)")
		return
	}
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	var body struct {
		ClientID     string `json:"client_id"`
		Name         string `json:"name"`
		PlanCode     string `json:"plan_code"`
		Edition      string `json:"edition"`
		AdminSubject string `json:"admin_subject"`
		CoreEndpoint string `json:"core_endpoint"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	newTenantID := strings.ToLower(strings.TrimSpace(body.ClientID))
	if !validateClientID(newTenantID) {
		errJSON(w, 400, "client_id inválido (slug [a-z0-9_-], 3–64 chars)")
		return
	}
	edition := licensing.NormalizeEdition(body.Edition)
	if edition == "" {
		errJSON(w, 400, "edition inválida (standard_b2b|enterprise_defense|authorized_gov)")
		return
	}
	planCode := strings.ToLower(strings.TrimSpace(body.PlanCode))
	if planCode == "" {
		planCode = "standard"
	}
	catalog := licensing.Catalog()
	plan, known := catalog[planCode]
	if !known {
		errJSON(w, 400, "plan_code inválido (standard|pro|enterprise)")
		return
	}
	adminSubject := strings.TrimSpace(body.AdminSubject)
	if adminSubject == "" {
		adminSubject = "admin"
	}
	kmsRef := kmsRefFor(newTenantID)
	onbRef := newIDFor("onb-")
	tn := store.Tenant{
		ClientID: newTenantID, Name: strings.TrimSpace(body.Name),
		KMSRef: kmsRef, Edition: edition, PlanCode: planCode,
		AdminSubject: adminSubject, OnboardingRef: onbRef,
		CreatedAtMs: time.Now().UnixMilli(),
	}
	if err := s.st.CreateTenant(r.Context(), tn); err != nil {
		if errors.Is(err, store.ErrTenantExists) {
			errJSON(w, http.StatusConflict, "tenant já existe")
			return
		}
		s.storeErr(w, "tenants", err)
		return
	}
	// Política observe de nascimento (INV-1/INV-5): nunca auto_contain.
	if err := s.st.SetPosture(r.Context(), newTenantID, "observe"); err != nil {
		s.storeErr(w, "posture", err)
	}
	plan.ClientID = newTenantID
	if err := s.st.UpsertTenantPlan(r.Context(), planToDTO(plan)); err != nil {
		s.storeErr(w, "tenant_plans", err)
	}
	if err := s.st.UpsertUser(r.Context(), store.User{
		ClientID: newTenantID, Subject: adminSubject, Role: "admin", MFA: true,
	}); err != nil {
		s.storeErr(w, "users", err)
	}
	s.audit(r.Context(), id, "tenant_onboard", fmt.Sprintf(
		"tenant=%s plan=%s edition=%s kms_ref=%s admin=%s onb=%s", newTenantID, planCode, edition, kmsRef, adminSubject, onbRef))
	s.seenTenants.Store(newTenantID, struct{}{})
	s.syncPolicyToCore(r.Context(), id, newTenantID, "tenant_onboard")
	writeJSON(w, http.StatusCreated, map[string]any{
		"tenant":           tn,
		"automation_level": "observe",
		"plan":             dtoToPlan(planToDTO(plan)),
		"install_command":  installCommandFor(newTenantID, body.CoreEndpoint),
		"next_steps": []string{
			"1. Admin inicial '" + adminSubject + "' deve concluir MFA no IdP.",
			"2. Gerar config do primeiro agente (comando acima) e registar no Core.",
			"3. Confirmar telemetria em Agentes; só depois rever a postura (nunca antes de validar).",
		},
	})
}

// newIDFor = newID (alias local para legibilidade).
func newIDFor(prefix string) string { return newID(prefix) }

// handleGetTenant: GET /api/v1/tenants/{client_id} (admin+MFA, mesmo tenant
// ou operador com provisionamento habilitado).
func (s *Server) handleGetTenant(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	target := strings.TrimSpace(r.PathValue("client_id"))
	if target == "" {
		target = id.ClientID
	}
	if target != id.ClientID && !s.cfg.TenantProvisioningEnabled {
		s.forbid(r.Context(), w, id, "tenant_cross_access", fmt.Errorf("acesso cross-tenant recusado"))
		return
	}
	tn, found, err := s.st.Tenant(r.Context(), target)
	if err != nil {
		s.storeErr(w, "tenants", err)
		return
	}
	if !found {
		tn = store.Tenant{ClientID: target, Edition: licensing.EditionStandardB2B, PlanCode: "standard"}
	}
	plan, _ := s.resolvePlan(target)
	s.audit(r.Context(), id, "tenant_view", "tenant="+target)
	writeJSON(w, 200, map[string]any{"tenant": tn, "plan": plan})
}

// handleGetTenantPlan: GET /api/v1/tenants/{client_id}/plan (admin+MFA do tenant).
func (s *Server) handleGetTenantPlan(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	target := strings.TrimSpace(r.PathValue("client_id"))
	if target == "" {
		target = id.ClientID
	}
	if target != id.ClientID && !s.cfg.TenantProvisioningEnabled {
		s.forbid(r.Context(), w, id, "tenant_plan_cross", fmt.Errorf("acesso cross-tenant recusado"))
		return
	}
	plan, enforced := s.resolvePlan(target)
	if plan == nil {
		plan = &licensing.Plan{ClientID: target, Code: "unlicensed"}
	}
	writeJSON(w, 200, map[string]any{
		"client_id": target, "plan": plan, "enforced": enforced,
	})
}

// editionOf devolve a edição registada do tenant; "" se não houver registo
// explícito (tenant implícito legado — sem gate de edição na API; o Core
// continua a aplicar o seu próprio gate por edição).
func (s *Server) editionOf(clientID string) string {
	tn, found, err := s.st.Tenant(context.Background(), clientID)
	if err != nil || !found || tn.Edition == "" {
		return ""
	}
	return licensing.NormalizeEdition(tn.Edition)
}

// hackBackBlockedByEdition: true quando há edição conhecida e ela não
// autoriza a Camada 3 (req. 3 — edição B2B padrão não expõe contra-ofensiva).
func (s *Server) hackBackBlockedByEdition(clientID string) bool {
	ed := s.editionOf(clientID)
	if ed == "" {
		return false
	}
	return !licensing.EditionAllowsHackBack(ed)
}

// moduleGate verifica o módulo do plano (só quando enforced).
// Devolve true se permitido; caso contrário escreve 403 + auditoria.
func (s *Server) moduleGate(w http.ResponseWriter, r *http.Request, id auth.Identity, clientID, module string) bool {
	plan, enforced := s.resolvePlan(clientID)
	if !enforced || plan == nil {
		return true
	}
	if plan.HasModule(module) {
		return true
	}
	s.audit(r.Context(), id, "license_module_denied", fmt.Sprintf("tenant=%s module=%s plan=%s", clientID, module, plan.Code))
	errJSON(w, http.StatusForbidden, fmt.Sprintf("módulo %q não habilitado no plano %q (licenciamento Prompt 12)", module, plan.Code))
	return false
}

// handlePutTenantPlan: PUT /api/v1/tenants/{client_id}/plan — define
// quotas/módulos a partir do catálogo (admin+MFA; cross-tenant só com
// provisionamento habilitado).
func (s *Server) handlePutTenantPlan(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	target := strings.TrimSpace(r.PathValue("client_id"))
	if target == "" {
		errJSON(w, 400, "client_id obrigatório no path")
		return
	}
	if target != id.ClientID && !s.cfg.TenantProvisioningEnabled {
		s.forbid(r.Context(), w, id, "tenant_plan_cross", fmt.Errorf("acesso cross-tenant recusado"))
		return
	}
	var body struct {
		PlanCode               string   `json:"plan_code"`
		Modules                []string `json:"modules"`
		MaxActiveAgents        *int     `json:"max_active_agents"`
		AuditRetentionDays     *int     `json:"audit_retention_days"`
		ForensicsRetentionDays *int     `json:"forensics_retention_days"`
		ExpiresAtMs            *int64   `json:"expires_at_ms"`
	}
	if err := decode(r, &body); err != nil {
		errJSON(w, 400, "JSON inválido")
		return
	}
	code := strings.ToLower(strings.TrimSpace(body.PlanCode))
	var plan licensing.Plan
	if base, known := licensing.Catalog()[code]; known {
		plan = base
	} else if code == "custom" {
		plan = licensing.Plan{Code: "custom"}
		if body.Modules != nil {
			plan.Modules = body.Modules
		}
	} else {
		errJSON(w, 400, "plan_code inválido (standard|pro|enterprise|custom)")
		return
	}
	plan.ClientID = target
	if body.MaxActiveAgents != nil {
		plan.MaxActiveAgents = *body.MaxActiveAgents
	}
	if body.AuditRetentionDays != nil {
		plan.AuditRetentionDays = *body.AuditRetentionDays
	}
	if body.ForensicsRetentionDays != nil {
		plan.ForensicsRetentionDays = *body.ForensicsRetentionDays
	}
	if body.ExpiresAtMs != nil {
		plan.ExpiresAtMs = *body.ExpiresAtMs
	}
	if plan.MaxActiveAgents < 0 || plan.AuditRetentionDays < 0 || plan.ForensicsRetentionDays < 0 {
		errJSON(w, 400, "quotas negativas inválidas")
		return
	}
	if err := s.st.UpsertTenantPlan(r.Context(), planToDTO(plan)); err != nil {
		s.storeErr(w, "tenant_plans", err)
		return
	}
	s.audit(r.Context(), id, "tenant_plan_update", fmt.Sprintf("tenant=%s plan=%s modules=%v", target, plan.Code, plan.Modules))
	writeJSON(w, 200, plan)
}

// handleIssueLicense: POST /api/v1/tenants/{client_id}/license — emite
// licença Ed25519 offline a partir do plano vigente (admin+MFA; fail-closed
// sem FCF_LICENSE_ED25519_SEED).
func (s *Server) handleIssueLicense(w http.ResponseWriter, r *http.Request) {
	id, ok := s.needAdminMFA(w, r)
	if !ok {
		return
	}
	target := strings.TrimSpace(r.PathValue("client_id"))
	if target == "" {
		errJSON(w, 400, "client_id obrigatório no path")
		return
	}
	if target != id.ClientID && !s.cfg.TenantProvisioningEnabled {
		s.forbid(r.Context(), w, id, "license_cross", fmt.Errorf("acesso cross-tenant recusado"))
		return
	}
	if len(s.cfg.LicensePriv) == 0 {
		errJSON(w, http.StatusServiceUnavailable, "FCF_LICENSE_ED25519_SEED nao configurado (fail-closed)")
		return
	}
	var body struct {
		ExpiresAtMs int64 `json:"expires_at_ms"`
		TTLSeconds  int64 `json:"ttl_seconds"`
	}
	_ = decode(r, &body)
	plan, _ := s.resolvePlan(target)
	if plan == nil {
		p := licensing.DefaultPlan(target)
		plan = &p
	}
	tn, found, _ := s.st.Tenant(r.Context(), target)
	edition := licensing.EditionStandardB2B
	if found && tn.Edition != "" {
		edition = tn.Edition
	}
	exp := body.ExpiresAtMs
	if exp == 0 {
		ttl := body.TTLSeconds
		if ttl <= 0 {
			ttl = 365 * 24 * 3600
		}
		exp = time.Now().Add(time.Duration(ttl) * time.Second).UnixMilli()
	}
	claims := licensing.Claims{
		LicenseID: newID("lic-"), ClientID: target, PlanCode: plan.Code,
		Modules: plan.Modules, MaxAgents: plan.MaxActiveAgents,
		AuditDays: plan.AuditRetentionDays, ForensicsDays: plan.ForensicsRetentionDays,
		Edition: edition, IssuedAtMs: time.Now().UnixMilli(), ExpiresAtMs: exp,
		Issuer: "fcf",
	}
	tok, err := licensing.Issue(s.cfg.LicensePriv, claims)
	if err != nil {
		errJSON(w, 503, err.Error())
		return
	}
	plan.LicenseToken = tok
	plan.ExpiresAtMs = exp
	if err := s.st.UpsertTenantPlan(r.Context(), planToDTO(*plan)); err != nil {
		s.storeErr(w, "tenant_plans", err)
		return
	}
	s.audit(r.Context(), id, "license_issue", fmt.Sprintf("tenant=%s license=%s plan=%s exp=%d", target, claims.LicenseID, plan.Code, exp))
	writeJSON(w, 201, map[string]any{"token": tok, "claims": claims})
}
