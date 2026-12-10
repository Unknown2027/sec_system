/**
 * Cliente HTTP tipado para o Control Plane (/api, Passo 6).
 * Base URL: VITE_API_BASE_URL; em dev o Vite faz proxy de /api para :8086.
 * O client_id NUNCA é forçado: a API deriva o tenant do JWT.
 */
import type {
  ActionResult, Approval, AuditResponse, AutomationLevel, CanariesResponse, Canary,
  EvidenceBundle, FeatureFlags, ForensicCasesResponse, ChainVerifyResult, KillSwitchResult,
  LegalTokenIssued, OptIn, OptInsResponse, OptInModule, PendingActionsResponse,
  PolicyEvaluateRequest, PolicyPlan, Posture, ProtectedAssetsResponse,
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

export interface SessionIdentity {
  token: string
  subject: string
  clientId: string
  role: string
  mfa: boolean
}

async function request<T>(
  session: SessionIdentity | null, method: string, path: string, body?: unknown,
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (session?.token) headers.Authorization = `Bearer ${session.token}`
  const init: RequestInit = { method, headers }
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

export const api = {
  health: (s: SessionIdentity | null) => request<{ status: string }>(s, 'GET', '/healthz'),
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
  createApproval: (
    s: SessionIdentity,
    body: { action_type: string; target: string; case_id?: string; approvers: string[]; roles: string[] },
  ) => request<Approval>(s, 'POST', '/api/v1/approvals', body),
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
}
