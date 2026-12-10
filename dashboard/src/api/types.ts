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
  monitoring: Record<OptInModule, { enabled: boolean; consent_record_ref?: string }>
  containment: { protected_assets: string[] }
  automation_level: AutomationLevel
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
  approvers: string[]
  approver_roles: string[]
  created_at_ms: number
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

export interface EvidenceBundle {
  client_id: string
  cases: ForensicCase[]
  chain_of_custody: ChainVerifyResult
  bundle_hash_sha256: string
}
