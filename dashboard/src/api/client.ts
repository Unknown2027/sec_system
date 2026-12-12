/**
 * Cliente HTTP tipado para o Control Plane (/api, Passo 6).
 * Base URL: VITE_API_BASE_URL; em dev o Vite faz proxy de /api para :8086.
 * O client_id NUNCA é forçado: a API deriva o tenant do JWT.
 */
import type {
  ActionResult, AgentsResponse, Approval, AuditResponse, AutomationLevel, CanariesResponse, Canary,
  EvidenceBundle, FeatureFlags, ForensicCasesResponse, ChainVerifyResult, Incident, IncidentDetail,
  IncidentFilters, IncidentsResponse, KillSwitchResult, LegalTokenIssued, OptIn, OptInsResponse,
  OptInModule, PendingActionsResponse, PendingApprovalsResponse, PolicyEvaluateRequest, PolicyPlan,
  Posture, ProtectedAssetsResponse, Role, SessionInfo, User, UsersResponse, VoiceCommandResponse,
  IntegrationConnector, IntegrationInput, IntegrationTestResult, IntegrationsResponse,
  DeliveriesResponse, DeadLettersResponse,
  Edition, ExecutiveReport, LicenseModule, OnboardResult, PlanCode, TenantPlan, TenantView,
} from './types'

export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

const BASE: string = (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? ''

/**
 * Identidade da sessão. token="" = sessão por cookie (modo real): o JWT do
 * IdP é trocado uma vez por POST /api/v1/auth/session e NUNCA é guardado
 * (nem em memória persistente nem em localStorage). csrfToken vem do cookie
 * fcf_csrf (double-submit, header X-CSRF-Token nas mutações).
 */
export interface SessionIdentity {
  token: string
  subject: string
  clientId: string
  role: string
  mfa: boolean
  csrfToken?: string
}

function csrfFromCookie(): string {
  if (typeof document === 'undefined') return ''
  const m = document.cookie.match(/(?:^|;\s*)fcf_csrf=([^;]*)/)
  return m?.[1] ? decodeURIComponent(m[1]) : ''
}

function isMutatingMethod(m: string): boolean {
  return m === 'POST' || m === 'PUT' || m === 'PATCH' || m === 'DELETE'
}

async function request<T>(
  session: SessionIdentity | null, method: string, path: string, body?: unknown,
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (session?.token) headers.Authorization = `Bearer ${session.token}`
  if (isMutatingMethod(method)) {
    const csrf = session?.csrfToken || csrfFromCookie()
    if (csrf) headers['X-CSRF-Token'] = csrf
  }
  const init: RequestInit = {
    method,
    headers,
    // Enviar cookies HttpOnly de sessão (mesma origem / CORS credentials).
    credentials: 'include',
  }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  let res: Response
  try {
    res = await fetch(`${BASE}${path}`, init)
  } catch (e) {
    throw new ApiError(0, `Control Plane inacessível (${BASE || 'mesma origem'}): ${String(e)}`)
  }
  const text = await res.text()
  let data: unknown = null
  if (text) {
    try { data = JSON.parse(text) as unknown } catch { data = { error: text } }
  }
  if (!res.ok) {
    const msg = data && typeof data === 'object' && 'error' in data
      ? String((data as { error: unknown }).error)
      : `HTTP ${res.status}`
    throw new ApiError(res.status, msg)
  }
  return data as T
}

/** Decodifica o payload de um JWT (a verificação é do servidor). */
export function decodeJwtPayload(token: string): Record<string, unknown> {
  const parts = token.split('.')
  if (parts.length !== 3) throw new Error('JWT malformado (esperadas 3 partes)')
  const b64 = parts[1]!.replace(/-/g, '+').replace(/_/g, '/')
  const padded = b64.padEnd(Math.ceil(b64.length / 4) * 4, '=')
  return JSON.parse(atob(padded)) as Record<string, unknown>
}

const enc = encodeURIComponent

/** Valida as claims mínimas do JWT e constrói a sessão local. */
export function sessionFromToken(token: string): SessionIdentity {
  const claims = decodeJwtPayload(token.trim())
  const { sub, client_id: clientId, role, exp } = claims
  if (typeof sub !== 'string' || !sub) throw new Error('JWT sem sub')
  if (typeof clientId !== 'string' || !clientId) throw new Error('JWT sem client_id')
  if (typeof role !== 'string' || !role) throw new Error('JWT sem role')
  if (typeof exp === 'number' && exp > 0 && Date.now() / 1000 > exp) throw new Error('JWT expirado')
  return { token: token.trim(), subject: sub, clientId, role, mfa: claims.mfa === true }
}

/** Constrói a identidade local a partir da resposta verificada do servidor. */
export function identityFromSession(info: SessionInfo): SessionIdentity {
  return {
    token: '',
    subject: info.subject,
    clientId: info.client_id,
    role: info.role,
    mfa: info.mfa === true,
    csrfToken: info.csrf_token || csrfFromCookie(),
  }
}

const enc0 = encodeURIComponent

export const api = {
  health: (s: SessionIdentity | null) => request<{ status: string }>(s, 'GET', '/healthz'),
  /** Troca o JWT do IdP (obtido via SSO) por sessão cookie HttpOnly+CSRF. */
  createSession: (accessToken: string) =>
    request<SessionInfo>(null, 'POST', '/api/v1/auth/session', { access_token: accessToken }),
  getSession: (s: SessionIdentity | null) => request<SessionInfo>(s, 'GET', '/api/v1/auth/session'),
  deleteSession: (s: SessionIdentity | null) => request<{ status: string }>(s, 'DELETE', '/api/v1/auth/session'),
  listUsers: (s: SessionIdentity) => request<UsersResponse>(s, 'GET', '/api/v1/users'),
  upsertUser: (s: SessionIdentity, body: { sub: string; role: Role; mfa: boolean }) =>
    request<User>(s, 'PUT', '/api/v1/users', body),
  deleteUser: (s: SessionIdentity, sub: string) =>
    request<{ removed: boolean; sub: string }>(s, 'DELETE', `/api/v1/users?sub=${enc0(sub)}`),
  getPosture: (s: SessionIdentity) => request<Posture>(s, 'GET', '/api/v1/posture'),
  putPosture: (s: SessionIdentity, level: AutomationLevel) =>
    request<Posture>(s, 'PUT', '/api/v1/posture', { automation_level: level }),
  getOptIns: (s: SessionIdentity) => request<OptInsResponse>(s, 'GET', '/api/v1/optins'),
  putOptIn: (s: SessionIdentity, module: OptInModule, o: OptIn) =>
    request<{ client_id: string; module: string; optin: OptIn }>(
      s, 'PUT', `/api/v1/optins/${module}`,
      { enabled: o.enabled, consent_record_ref: o.consent_record_ref ?? '' },
    ),
  getFeatureFlags: (s: SessionIdentity) =>
    request<FeatureFlags>(s, 'GET', '/api/v1/flags/feature_flags'),
  getProtected: (s: SessionIdentity) =>
    request<ProtectedAssetsResponse>(s, 'GET', '/api/v1/protected-assets'),
  addProtected: (s: SessionIdentity, asset: string) =>
    request<ProtectedAssetsResponse>(s, 'POST', '/api/v1/protected-assets', { asset }),
  deleteProtected: (s: SessionIdentity, asset: string) =>
    request<ProtectedAssetsResponse>(s, 'DELETE', `/api/v1/protected-assets?asset=${enc(asset)}`),
  getCanaries: (s: SessionIdentity) => request<CanariesResponse>(s, 'GET', '/api/v1/canaries'),
  createCanary: (s: SessionIdentity, kind: string, target: string, active: boolean) =>
    request<Canary>(s, 'POST', '/api/v1/canaries', { kind, target, active }),
  deleteCanary: (s: SessionIdentity, id: string) =>
    request<{ status: string }>(s, 'DELETE', `/api/v1/canaries/${enc(id)}`),
  evaluatePolicy: (s: SessionIdentity, body: PolicyEvaluateRequest) =>
    request<PolicyPlan>(s, 'POST', '/api/v1/policy/evaluate', body),
  /** Etapa 1 do 4-olhos: cria pedido pending (sem approvers/roles declarados). */
  createApproval: (
    s: SessionIdentity,
    body: { action_type: string; target: string; case_id?: string },
  ) => request<Approval>(s, 'POST', '/api/v1/approvals', body),
  /** Fila de pendentes para o 2.º aprovador. */
  pendingApprovals: (s: SessionIdentity) =>
    request<PendingApprovalsResponse>(s, 'GET', '/api/v1/approvals'),
  /** Etapa 2: confirmação por 2.ª identidade autenticada distinta (MFA). */
  confirmApproval: (s: SessionIdentity, id: string) =>
    request<Approval>(s, 'POST', `/api/v1/approvals/${enc0(id)}/confirm`),
  issueLegalToken: (
    s: SessionIdentity,
    body: {
      case_id: string; jurisdiction: string; techniques: string[]; scope_allowlist: string[]
      approval_id?: string; ttl_seconds?: number
    },
  ) => request<LegalTokenIssued>(s, 'POST', '/api/v1/legal/tokens', body),
  dispatchAction: (
    s: SessionIdentity,
    body: {
      decision_id: string; action_type: string; target: string; case_id?: string
      legal_token?: string; approval_id?: string; ttl_seconds?: number
      capture_forensic?: boolean; params?: Record<string, string>
    },
  ) => request<ActionResult>(s, 'POST', '/api/v1/actions', body),
  pendingActions: (s: SessionIdentity) =>
    request<PendingActionsResponse>(s, 'GET', '/api/v1/actions/pending'),
  killSwitch: (
    s: SessionIdentity,
    body: { token_id?: string; case_id?: string; action_id?: string; decision_id?: string; reason?: string },
  ) => request<KillSwitchResult>(s, 'POST', '/api/v1/kill-switch', body),
  forensicCases: (s: SessionIdentity) =>
    request<ForensicCasesResponse>(s, 'GET', '/api/v1/forensics/cases'),
  verifyChain: (s: SessionIdentity) =>
    request<ChainVerifyResult>(s, 'GET', '/api/v1/forensics/verify-chain'),
  exportBundle: (s: SessionIdentity, reason: string) =>
    request<EvidenceBundle>(s, 'POST', '/api/v1/forensics/export', { reason }),
  audit: (s: SessionIdentity) => request<AuditResponse>(s, 'GET', '/api/v1/audit'),
  /** Prompt 3: inventário de agentes registados no Core (tenant da sessão). */
  listAgents: (s: SessionIdentity) => request<AgentsResponse>(s, 'GET', '/api/v1/agents'),
  /** Prompt 4: feed real de incidentes (filtros + paginação). */
  listIncidents: (s: SessionIdentity, f: IncidentFilters = {}) => {
    const qs = new URLSearchParams()
    if (f.severity !== undefined) qs.set('severity', String(f.severity))
    if (f.stage) qs.set('stage', f.stage)
    if (f.status) qs.set('status', f.status)
    if (f.since !== undefined) qs.set('since', String(f.since))
    if (f.until !== undefined) qs.set('until', String(f.until))
    if (f.limit !== undefined) qs.set('limit', String(f.limit))
    if (f.offset !== undefined) qs.set('offset', String(f.offset))
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    return request<IncidentsResponse>(s, 'GET', `/api/v1/incidents${suffix}`)
  },
  incident: (s: SessionIdentity, id: string) =>
    request<IncidentDetail>(s, 'GET', `/api/v1/incidents/${enc(id)}`),
  /** Triagem SOC (audit obrigatório no servidor). */
  patchIncidentStatus: (s: SessionIdentity, id: string, status: string) =>
    request<{ incident: Incident }>(s, 'PATCH', `/api/v1/incidents/${enc(id)}/status`, { status }),
  /** Prompt 13: comando de voz (só leitura/draft — nunca executa). */
  voiceCommand: (s: SessionIdentity, transcript: string, lang?: string) =>
    request<VoiceCommandResponse>(s, 'POST', '/api/v1/assistant/voice-command', { transcript, lang }),
  /** Prompt 10: integrações SIEM/SOAR/webhooks/alertas (admin-only no servidor). */
  listIntegrations: (s: SessionIdentity) => request<IntegrationsResponse>(s, 'GET', '/api/v1/integrations'),
  createIntegration: (s: SessionIdentity, body: IntegrationInput) =>
    request<IntegrationConnector>(s, 'POST', '/api/v1/integrations', body),
  updateIntegration: (s: SessionIdentity, id: string, body: IntegrationInput) =>
    request<IntegrationConnector>(s, 'PUT', `/api/v1/integrations/${enc(id)}`, body),
  deleteIntegration: (s: SessionIdentity, id: string) =>
    request<{ status: string }>(s, 'DELETE', `/api/v1/integrations/${enc(id)}`),
  testIntegration: (s: SessionIdentity, id: string) =>
    request<IntegrationTestResult>(s, 'POST', `/api/v1/integrations/${enc(id)}/test`),
  /** Prompt 12: onboarding comercial (admin+MFA operador; provisionamento opt-in no servidor). */
  createTenant: (s: SessionIdentity, body: {
    client_id: string; name?: string; plan_code?: PlanCode | string
    edition?: Edition | string; admin_subject?: string; core_endpoint?: string
  }) => request<OnboardResult>(s, 'POST', '/api/v1/tenants', body),
  getTenant: (s: SessionIdentity, clientId: string) =>
    request<TenantView>(s, 'GET', `/api/v1/tenants/${enc0(clientId)}`),
  getTenantPlan: (s: SessionIdentity, clientId: string) =>
    request<{ client_id: string; plan: TenantPlan; enforced: boolean }>(s, 'GET', `/api/v1/tenants/${enc0(clientId)}/plan`),
  putTenantPlan: (s: SessionIdentity, clientId: string, body: {
    plan_code?: PlanCode | string; modules?: LicenseModule[] | string[]
    max_active_agents?: number; audit_retention_days?: number
    forensics_retention_days?: number; expires_at_ms?: number
  }) => request<TenantPlan>(s, 'PUT', `/api/v1/tenants/${enc0(clientId)}/plan`, body),
  issueLicense: (s: SessionIdentity, clientId: string, body: { ttl_seconds?: number; expires_at_ms?: number } = {}) =>
    request<{ token: string; claims: Record<string, unknown> }>(s, 'POST', `/api/v1/tenants/${enc0(clientId)}/license`, body),
  /** Prompt 12: relatório executivo (JSON). HTML via downloadReportHtml. */
  executiveReport: (s: SessionIdentity) => request<ExecutiveReport>(s, 'GET', '/api/v1/reports/executive'),
  /** Descarrega o HTML standalone do relatório (imprimível em PDF no browser). */
  downloadReportHtml: async (s: SessionIdentity): Promise<string> => {
    const headers: Record<string, string> = { Accept: 'text/html' }
    if (s.token) headers.Authorization = `Bearer ${s.token}`
    const csrf = s.csrfToken || csrfFromCookie()
    if (csrf) headers['X-CSRF-Token'] = csrf
    const res = await fetch(`${BASE}/api/v1/reports/executive?format=html`, {
      method: 'GET', headers, credentials: 'include',
    })
    if (!res.ok) throw new ApiError(res.status, `relatório HTML: HTTP ${res.status}`)
    return res.text()
  },
  listDeliveries: (s: SessionIdentity) => request<DeliveriesResponse>(s, 'GET', '/api/v1/integrations/deliveries'),
  deadLetters: (s: SessionIdentity) => request<DeadLettersResponse>(s, 'GET', '/api/v1/integrations/dead-letters'),
  /** Prompt 13: fallback de áudio (MediaRecorder) quando não há SpeechRecognition. */
  voiceAudioCommand: (s: SessionIdentity, audioB64: string, lang?: string) =>
    request<VoiceCommandResponse>(s, 'POST', '/api/v1/assistant/voice-command', { transcript: '', audio_b64: audioB64, lang }),
  /** Prompt 4: stream SSE autenticado (cookie de sessão; sem JWT no browser). */
  streamIncidents: (onIncident: (inc: Incident) => void, onError?: (e: Event) => void) => {
    const es = new EventSource(`${BASE}/api/v1/stream`, { withCredentials: true })
    es.addEventListener('incident', (e: Event) => {
      try {
        onIncident(JSON.parse((e as MessageEvent<string>).data) as Incident)
      } catch {
        /* frame malformado: ignorar (o cliente reconcilia via GET) */
      }
    })
    if (onError) es.onerror = onError
    return es
  },
}
