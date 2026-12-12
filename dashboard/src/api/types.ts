/**
 * Tipos espelhando os contratos reais de /api no Passo 6
 * (api/internal/httpapi, store, policy, legal, forensics).
 * Nada de campos inventados: o que a API não devolve não é tipado aqui.
 */

export type Role =
  | 'viewer'
  | 'soc_analyst'
  | 'incident_responder'
  | 'forensic_investigator'
  | 'legal_approver'
  | 'admin'

/** Claims do JWT de acesso (auth.Claims no Go). */
export interface JwtClaims {
  sub: string
  client_id: string
  role: Role
  mfa?: boolean
  exp?: number
  iat?: number
  iss?: string
}

export type AutomationLevel = 'observe' | 'dry_run' | 'auto_contain'

export interface Posture {
  client_id: string
  automation_level: AutomationLevel
}

export type OptInModule = 'ueba' | 'dlp' | 'network_traffic'

export interface OptIn {
  enabled: boolean
  consent_record_ref?: string
}

export interface OptInsResponse {
  client_id: string
  optins: Record<OptInModule, OptIn>
}

export interface FeatureFlags {
  version: string
  client_id: string
  // Prompt 12: edição jurídica do tenant (standard_b2b por omissão).
  edition?: string
  monitoring: Record<OptInModule, { enabled: boolean; consent_record_ref?: string }>
  containment: { protected_assets: string[] }
  automation_level: AutomationLevel
  // Prompt 13 (INV-1): assistente de voz; false por defeito.
  voice_assistant?: { enabled: boolean; tts_alerts_enabled: boolean }
}

/** Prompt 4: incidente correlacionado real (feed Kafka → store da API). */
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'false_positive'

export interface Incident {
  id: string
  client_id: string
  title: string
  severity: number // 0 INFO | 1 WARNING | 2 CRITICAL
  severity_label: string
  attack_stage: string
  stages: string[]
  ttps: string[]
  ml_score: number
  rationale: string
  matched_rule_id?: string
  // Prompt 7: Threat Intelligence agregada.
  ti_score?: number
  ti_tags?: string[]
  ti_indicators?: string[]
  ti_reputation?: string
  approved: boolean
  status: IncidentStatus | string
  host: string
  source_ip: string
  event_ids: string[]
  decision_ids: string[]
  decision_id: string
  forensic_ref?: string
  first_seen_ms: number
  last_seen_ms: number
  created_at_ms: number
  updated_at_ms: number
}

export interface IncidentsResponse {
  client_id: string
  incidents: Incident[]
  total: number
  limit: number
  offset: number
}

export interface IncidentDetail {
  incident: Incident
  events: Array<{ event_id: string }>
  policy_plan: PolicyPlan
}

export interface IncidentFilters {
  severity?: number
  stage?: string
  status?: string
  since?: number
  until?: number
  limit?: number
  offset?: number
}

/** Prompt 13: resposta do endpoint de voz (nunca executa ações). */
export interface VoiceCommandResponse {
  intent: string
  speech_text: string
  navigate_to?: string
  draft?: Record<string, unknown>
  requires_manual_confirmation?: boolean
  data?: Record<string, unknown>
}

export interface Canary {
  id: string
  client_id: string
  kind: string
  target: string
  active: boolean
  created_at_ms: number
}

export interface CanariesResponse {
  client_id: string
  canaries: Canary[]
}

export interface ProtectedAssetsResponse {
  client_id: string
  protected_assets: string[]
}

/** Agente registado no Core (Prompt 3: GET /api/v1/agents → ListAgents). */
export interface AgentInfo {
  agent_id: string
  client_id: string
  os: string
  version: string
  status: string
  sensors: Record<string, string>
  last_seen_ms: number
  registered_at_ms: number
  policy_revision: number
}

export interface AgentsResponse {
  client_id: string
  agents: AgentInfo[]
}

export interface PolicyRule {
  id: string
  enabled: boolean
  canary_touch?: boolean
  ml_score_gt?: number
  min_severity?: number
  actions: string[]
  ttl_seconds?: number
  skip_if_protected: boolean
}

export interface PolicyEvaluateRequest {
  client_id?: string
  target: string
  canary_touch: boolean
  ml_score: number
  severity?: number
  kind?: string
  rules?: PolicyRule[]
}

export interface PolicyPlan {
  matched_rule_id?: string
  automation_level: AutomationLevel
  actions: string[]
  blocked_protected_actions?: string[]
  ttl_seconds?: number
  observe_only: boolean
}

export interface Approval {
  id: string
  client_id: string
  action_type: string
  target: string
  case_id?: string
  status: 'pending' | 'approved' | 'rejected'
  requester_subject: string
  confirmer_subject?: string
  confirmer_role?: string
  confirmed_at_ms?: number
  approvers: string[]
  approver_roles: string[]
  created_at_ms: number
}

export interface PendingApprovalsResponse {
  client_id: string
  approvals: Approval[]
}

export interface SessionInfo {
  subject: string
  client_id: string
  role: string
  mfa: boolean
  csrf_token: string
}

export interface User {
  client_id: string
  sub: string
  role: string
  mfa: boolean
}

export interface UsersResponse {
  client_id: string
  users: User[]
}

export interface LegalTokenClaims {
  token_id: string
  case_id: string
  client_id: string
  jurisdiction: string
  techniques: string[]
  scope_allowlist: string[]
  not_before_ms: number
  expires_at_ms: number
  issued_by?: string
  approval_id?: string
}

export interface LegalTokenIssued {
  token: string
  claims: LegalTokenClaims
}

export interface PendingAction {
  action_id: string
  client_id: string
  decision_id: string
  case_id?: string
  action_type: string
  target: string
  expires_at_ms: number
  rolled_back: boolean
}

export interface PendingActionsResponse {
  client_id: string
  actions: PendingAction[]
}

export interface ActionResult {
  status: string
  action_id?: string
  action_type?: string
  target?: string
  case_id?: string
  forensic_ref?: string
  reversible?: boolean
  expires_at_ms?: number
}

export interface KillSwitchResult {
  status: string
  rolled_back?: number
  action_ids?: string[]
  tokens_revoked?: number
  detail?: string
  core_error?: string
}

export interface AuditEntry {
  seq: number
  timestamp_ms: number
  actor: string
  client_id: string
  action: string
  detail: string
  prev_hash: string
  hash: string
}

export interface AuditResponse {
  client_id: string
  entries: AuditEntry[]
}

export interface ForensicCase {
  forensic_ref: string
  decision_id: string
  client_id: string
  target: string
  src_ip: string
  src_port: string
  timestamp_utc_ms: string
  evidence_hash_sha256: string
  // Campos do store Rust fcf-forensics (Passo 8) — ausentes no fallback do Core.
  incident_id?: string
  evidence_ids?: string[]
  provenance?: string
  simulation?: boolean
  kind?: string
  evidence_hash_sha512?: string
}

export interface ForensicCasesResponse {
  client_id: string
  cases: ForensicCase[]
}

export interface ChainVerifyResult {
  client_id: string
  checked: number
  valid: boolean
  detail: string
  // Store Rust fcf-forensics (Passo 8); ausentes no fallback do Core.
  source?: string
  head_hash?: string
  tampered_seq?: number
}

/** Prompt 10: conectores SIEM/SOAR/alertas (espelho de integrations.Connector). */
export type IntegrationKind = 'syslog' | 'cef' | 'leef' | 'webhook' | 'slack' | 'teams' | 'pagerduty' | 'email'

export interface IntegrationConnector {
  id: string
  client_id: string
  name: string
  kind: IntegrationKind | string
  enabled: boolean
  url?: string
  format?: string
  min_severity: number
  events?: string[]
  headers?: Record<string, string>
  has_secret: boolean
  smtp_host?: string
  smtp_port?: number
  smtp_from?: string
  smtp_to?: string[]
  smtp_user?: string
  has_smtp_pass: boolean
  sync_level?: string
  created_at_ms: number
  updated_at_ms: number
}

export interface IntegrationInput {
  name: string
  kind: IntegrationKind
  enabled?: boolean
  url?: string
  format?: string
  min_severity?: number
  events?: string[]
  secret?: string
  smtp_host?: string
  smtp_port?: number
  smtp_from?: string
  smtp_to?: string[]
  smtp_user?: string
  smtp_pass?: string
  sync_level?: string
}

export interface IntegrationDelivery {
  id: string
  client_id: string
  connector_id: string
  event_type: string
  status: 'queued' | 'delivered' | 'failed' | 'dead_letter' | string
  attempts: number
  http_status?: number
  error?: string
  next_retry_ms?: number
  created_at_ms: number
  updated_at_ms: number
}

export interface IntegrationsResponse { client_id: string; integrations: IntegrationConnector[] }
export interface DeliveriesResponse { client_id: string; deliveries: IntegrationDelivery[] }
export interface DeadLettersResponse { client_id: string; dead_letters: IntegrationDelivery[] }
export interface IntegrationTestResult {
  status: string
  connector_id: string
  http_status: number
  error?: string
  delivery?: IntegrationDelivery
}

export interface EvidenceBundle {
  client_id: string
  cases: ForensicCase[]
  chain_of_custody: ChainVerifyResult
  bundle_hash_sha256: string

}
/** Prompt 12: tenant comercial + plano/quotas/módulos + relatório executivo. */
export type Edition = 'standard_b2b' | 'enterprise_defense' | 'authorized_gov'
export type PlanCode = 'standard' | 'pro' | 'enterprise' | 'custom'
export type LicenseModule = 'core_defense' | 'deception' | 'ml_scoring' | 'forensics_pro'

export interface Tenant {
  client_id: string
  name?: string
  kms_ref?: string
  edition: Edition
  plan_code?: string
  admin_subject?: string
  onboarding_ref?: string
  created_at_ms?: number
}

export interface TenantPlan {
  client_id: string
  plan_code: PlanCode | string
  max_active_agents: number
  audit_retention_days: number
  forensics_retention_days: number
  modules: LicenseModule[] | string[]
  expires_at_ms?: number
  license_token?: string
  updated_at_ms?: number
}

export interface OnboardResult {
  tenant: Tenant
  automation_level: string
  plan: TenantPlan
  install_command: string
  next_steps: string[]
}

export interface TenantView {
  tenant: Tenant
  plan: TenantPlan | null
}

export interface ExecutiveReport {
  client_id: string
  generated_at_ms: number
  posture: string
  edition: Edition | string
  plan: TenantPlan | null
  plan_enforced: boolean
  incidents: {
    total: number
    open: number
    contained: number
    resolved: number
    false_positive: number
    by_status: Record<string, number>
    by_severity: Record<string, number>
    mttr_ms: number
    top_hosts: Record<string, number>
  }
  agents: { total: number; active: number; quota: number; source: string; hosts?: string[] }
  consents: { modules: Record<OptInModule, OptIn>; all_off: boolean }
  custody_chain: { valid: boolean; checked: number; detail: string; cases: number }
  audit: { entries: number; last_ms: number }
  protected_assets: number
}

