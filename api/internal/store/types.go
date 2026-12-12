// Package store: persistência do Control Plane chaveada por client_id
// (isolamento multi-tenant), com log de auditoria encadeado por hash
// (tamper-evidente). Duas implementações da interface Store:
//
//   - MemoryStore: volátil, para testes e dev sem base de dados.
//   - PostgresStore: PostgreSQL via pgx/v5 (queries parametrizadas, TX ACID).
package store

import (
	"context"
	"strings"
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

// Estados do fluxo 4-olhos em duas etapas.
const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalRejected = "rejected"
)

// Approval é um pedido de ação unilateral (pending) confirmado depois por um
// SEGUNDO utilizador autenticado distinto (approved). Approvers/Roles são
// derivados (requester+confirmer) apenas para compatibilidade de leitura.
type Approval struct {
	ID               string   `json:"id"`
	ClientID         string   `json:"client_id"`
	ActionType       string   `json:"action_type"`
	Target           string   `json:"target"`
	CaseID           string   `json:"case_id,omitempty"`
	Status           string   `json:"status"` // pending|approved|rejected
	RequesterSubject string   `json:"requester_subject"`
	ConfirmerSubject string   `json:"confirmer_subject,omitempty"`
	ConfirmerRole    string   `json:"confirmer_role,omitempty"`
	ConfirmedAtMs    int64    `json:"confirmed_at_ms,omitempty"`
	Approvers        []string `json:"approvers"`
	Roles            []string `json:"approver_roles"`
	CreatedAt        int64    `json:"created_at_ms"`
}

// User é um utilizador do tenant (gestão por admin+MFA). Role é o papel RBAC.
type User struct {
	ClientID string `json:"client_id"`
	Subject  string `json:"sub"`
	Role     string `json:"role"`
	MFA      bool   `json:"mfa"`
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
// Tenant é o registo comercial de um cliente (Prompt 12 onboarding).
// client_id é a chave estável; Edition separa juridicamente a Camada 3.
}
type Tenant struct {
	ClientID      string `json:"client_id"`
	Name          string `json:"name,omitempty"`
	KMSRef        string `json:"kms_ref,omitempty"`        // chave dedicada (referência, nunca material)
	Edition       string `json:"edition"`                  // standard_b2b|enterprise_defense|authorized_gov
	PlanCode      string `json:"plan_code,omitempty"`
	AdminSubject  string `json:"admin_subject,omitempty"`  // utilizador admin inicial
	OnboardingRef string `json:"onboarding_ref,omitempty"` // trilha de provisionamento
	CreatedAtMs   int64  `json:"created_at_ms"`
}

// TenantPlanDTO é o plano persistido (espelho de licensing.Plan).
type TenantPlanDTO struct {
	ClientID               string   `json:"client_id"`
	Code                   string   `json:"plan_code"`
	MaxActiveAgents        int      `json:"max_active_agents"`
	AuditRetentionDays     int      `json:"audit_retention_days"`
	ForensicsRetentionDays int      `json:"forensics_retention_days"`
	Modules                []string `json:"modules"`
	ExpiresAtMs            int64    `json:"expires_at_ms,omitempty"`
	LicenseToken           string   `json:"license_token,omitempty"`
	UpdatedAtMs            int64    `json:"updated_at_ms,omitempty"`
}

// Incident é um incidente correlacionado (Prompt 4: feed real). Campos XAI
// (ml_score/rationale/ttps/attack_stage/matched_rule) vêm das decisões do
// Core; stages/event_ids vêm da correlação do pipeline. Status é a triagem
// SOC mutável apenas via PATCH (auditado).
type Incident struct {
	ID            string   `json:"id"`
	ClientID      string   `json:"client_id"`
	Title         string   `json:"title"`
	Severity      int      `json:"severity"` // 0 INFO | 1 WARNING | 2 CRITICAL
	SeverityLabel string   `json:"severity_label"`
	AttackStage   string   `json:"attack_stage,omitempty"`
	Stages        []string `json:"stages,omitempty"`
	TTPs          []string `json:"ttps,omitempty"`
	MLScore       float32  `json:"ml_score"`
	Rationale     string   `json:"rationale,omitempty"`
	MatchedRuleID string   `json:"matched_rule_id,omitempty"`
	// Prompt 7: Threat Intelligence agregada (pipeline → feed → dashboard).
	TIScore      float64  `json:"ti_score,omitempty"`
	TITags       []string `json:"ti_tags,omitempty"`
	TIIndicators []string `json:"ti_indicators,omitempty"`
	TIReputation string   `json:"ti_reputation,omitempty"`
	Approved     bool     `json:"approved"`
	Status        string   `json:"status"` // open|investigating|contained|resolved|false_positive
	Host          string   `json:"host,omitempty"`
	SourceIP      string   `json:"source_ip,omitempty"`
	EventIDs      []string `json:"event_ids,omitempty"`
	DecisionIDs   []string `json:"decision_ids,omitempty"`
	DecisionID    string   `json:"decision_id,omitempty"` // decisão principal (mais recente)
	ForensicRef   string   `json:"forensic_ref,omitempty"`
	FirstSeenMs   int64    `json:"first_seen_ms"`
	LastSeenMs    int64    `json:"last_seen_ms"`
	CreatedAtMs   int64    `json:"created_at_ms"`
	UpdatedAtMs   int64    `json:"updated_at_ms"`
}

func SeverityLabel(sev int) string {
	switch sev {
	case 2:
		return "CRITICAL"
	case 1:
		return "WARNING"
	default:
		return "INFO"
	}
}

var ValidIncidentStatus = map[string]bool{
	"open": true, "investigating": true, "contained": true,
	"resolved": true, "false_positive": true,
}

// IncidentFilter: filtros de listagem (todos opcionais, AND).
type IncidentFilter struct {
	Severity *int
	Stage    string
	Status   string
	SinceMs  int64 // last_seen >=
	UntilMs  int64 // last_seen <=
	Limit    int
	Offset   int
}

var ValidModules = map[string]bool{"ueba": true, "dlp": true, "network_traffic": true}
var ValidAutomation = map[string]bool{"observe": true, "dry_run": true, "auto_contain": true}

func ConsentValid(ref string) bool {
	t := strings.TrimSpace(ref)
	return t != "" && !strings.EqualFold(t, "null")
}

// Store é o contrato de persistência do Control Plane. Todos os métodos
// recebem context e devolvem erro: em caso de falha de DB os handlers devem
// falhar fechado (nunca despachar ações nem conceder acessos).
type Store interface {
	Audit(ctx context.Context, actor, clientID, action, detail string) (AuditEntry, error)
	AuditLog(ctx context.Context, clientID string) ([]AuditEntry, error)

	SetPosture(ctx context.Context, clientID, level string) error
	Posture(ctx context.Context, clientID string) (Posture, error)

	SetOptIn(ctx context.Context, clientID, module string, o OptIn) error
	OptIns(ctx context.Context, clientID string) (map[string]OptIn, error)

	AddProtected(ctx context.Context, clientID, asset string) error
	RemoveProtected(ctx context.Context, clientID, asset string) (bool, error)
	IsProtected(ctx context.Context, clientID, target string) (bool, error)
	ProtectedAssets(ctx context.Context, clientID string) ([]string, error)

	AddCanary(ctx context.Context, c Canary) (Canary, error)
	Canaries(ctx context.Context, clientID string) ([]Canary, error)
	RemoveCanary(ctx context.Context, clientID, id string) (bool, error)

	PutApproval(ctx context.Context, a *Approval) error
	Approval(ctx context.Context, id, clientID string) (*Approval, bool, error)
	FindApproval(ctx context.Context, clientID, actionType, target, caseID string) (*Approval, bool, error)
	ConfirmApproval(ctx context.Context, id, clientID, confirmerSubject, confirmerRole string) (*Approval, bool, error)
	PendingApprovals(ctx context.Context, clientID string) ([]*Approval, error)

	UpsertUser(ctx context.Context, u User) error
	Users(ctx context.Context, clientID string) ([]User, error)
	DeleteUser(ctx context.Context, clientID, subject string) (bool, error)

	PutToken(ctx context.Context, t *LegalTokenRecord) error
	TokenRevoked(ctx context.Context, tokenID string) (bool, error)
	RevokeToken(ctx context.Context, tokenID string) (bool, error)
	RevokeByCase(ctx context.Context, clientID, caseID string) (int, error)

	PutPending(ctx context.Context, p *PendingAction) error
	Pending(ctx context.Context, clientID string) ([]*PendingAction, error)
	ExpireDue(ctx context.Context, clientID string, now int64) ([]*PendingAction, error)
	MarkRolledBack(ctx context.Context, actionID, clientID string) error

	// Prompt 4: incidentes correlacionados (isolados por client_id).
	// PutIncident faz upsert por (client_id, id): preserva status/created_at
	// em reingestões; devolve o registo guardado.
	PutIncident(ctx context.Context, inc *Incident) (*Incident, error)
	// Incidents lista com filtros; total = nº antes da paginação.
	Incidents(ctx context.Context, clientID string, f IncidentFilter) ([]*Incident, int, error)
	Incident(ctx context.Context, clientID, id string) (*Incident, bool, error)
	// UpdateIncidentStatus muda o estado de triagem; (nil,false,nil) se não existir.
	UpdateIncidentStatus(ctx context.Context, clientID, id, status string) (*Incident, bool, error)

	// Prompt 10: integrações SIEM/SOAR (isoladas por client_id).
	PutConnector(ctx context.Context, c *Connector) (*Connector, error)
	Connectors(ctx context.Context, clientID string) ([]*Connector, error)
	ConnectorByID(ctx context.Context, clientID, id string) (*Connector, bool, error)
	DeleteConnector(ctx context.Context, clientID, id string) (bool, error)
	PutDelivery(ctx context.Context, d *Delivery) (*Delivery, error)
	Deliveries(ctx context.Context, clientID, connectorID string, limit int) ([]*Delivery, error)
	UpdateDelivery(ctx context.Context, d *Delivery) error
	DeadLetters(ctx context.Context, clientID string) ([]*Delivery, error)

	// Prompt 12: onboarding comercial + licenciamento/quotas por tenant.
	// CreateTenant falha se o client_id já existir (409 no handler).
	CreateTenant(ctx context.Context, t Tenant) error
	Tenant(ctx context.Context, clientID string) (Tenant, bool, error)
	UpsertTenantPlan(ctx context.Context, p TenantPlanDTO) error
	TenantPlan(ctx context.Context, clientID string) (TenantPlanDTO, bool, error)

	// Close liberta recursos (no-op na implementação em memória).
	Close()
}
