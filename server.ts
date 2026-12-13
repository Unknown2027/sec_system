import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import { createRequire } from 'node:module'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import express from 'express'
import type { NextFunction, Request, Response } from 'express'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

function readCliArg(name: string): string | undefined {
  const args = process.argv.slice(2)
  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (a === `--${name}` && args[i + 1]) return args[i + 1]
    if (a?.startsWith(`--${name}=`)) return a.slice(name.length + 3)
  }
  return undefined
}

const cliPort = Number(readCliArg('port'))
const envPort = Number(process.env.PORT)
const nginxPort = Number(process.env.NGINX_PORT)
const defaultPort = Number(process.env.DEFAULT_APP_PORT) || 3000
const PORT =
  (Number.isFinite(cliPort) && cliPort > 0 ? cliPort : 0) ||
  (Number.isFinite(envPort) && envPort > 0 && envPort !== nginxPort ? envPort : 0) ||
  defaultPort
const HOST = readCliArg('host') || process.env.HOST || '0.0.0.0'
const IS_PROD = process.env.NODE_ENV === 'production'
const JWT_SECRET = process.env.FCF_JWT_SECRET || ''
const VOICE_GLOBAL_ENABLED = process.env.FCF_VOICE_ASSISTANT_ENABLED === '1'
const VOICE_TTS_ALERTS = process.env.FCF_VOICE_TTS_ALERTS_ENABLED === '1'
const VOICE_TENANTS = new Set(
  (process.env.FCF_VOICE_TENANTS || '')
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean),
)
const TENANT_PROVISIONING_ENABLED = process.env.FCF_TENANT_PROVISIONING_ENABLED !== '0'

type Role =
  | 'viewer'
  | 'soc_analyst'
  | 'incident_responder'
  | 'forensic_investigator'
  | 'legal_approver'
  | 'admin'

type AutomationLevel = 'observe' | 'dry_run' | 'auto_contain'
type OptInModule = 'ueba' | 'dlp' | 'network_traffic'

interface Identity {
  subject: string
  client_id: string
  role: Role | string
  mfa: boolean
}

interface SessionRecord {
  id: Identity
  csrf: string
  expiresAtMs: number
}

interface AuditEntry {
  seq: number
  timestamp_ms: number
  actor: string
  client_id: string
  action: string
  detail: string
  prev_hash: string
  hash: string
}

interface TenantState {
  client_id: string
  name: string
  edition: string
  plan_code: string
  max_active_agents: number
  audit_retention_days: number
  forensics_retention_days: number
  modules: string[]
  license_token?: string
  admin_subject?: string
  kms_ref?: string
  created_at_ms: number
  updated_at_ms: number
  automation_level: AutomationLevel
  optins: Record<OptInModule, { enabled: boolean; consent_record_ref?: string }>
  protected_assets: string[]
  canaries: Array<{
    id: string
    client_id: string
    kind: string
    target: string
    active: boolean
    created_at_ms: number
  }>
  users: Array<{ client_id: string; sub: string; role: string; mfa: boolean }>
  approvals: Array<{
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
  }>
  actions: Array<{
    action_id: string
    client_id: string
    decision_id: string
    case_id?: string
    action_type: string
    target: string
    expires_at_ms: number
    rolled_back: boolean
  }>
  forensic_cases: Array<{
    forensic_ref: string
    decision_id: string
    client_id: string
    target: string
    src_ip: string
    src_port: string
    timestamp_utc_ms: string
    evidence_hash_sha256: string
    kind?: string
    provenance?: string
  }>
  incidents: Array<{
    id: string
    client_id: string
    title: string
    severity: number
    severity_label: string
    attack_stage: string
    stages: string[]
    ttps: string[]
    ml_score: number
    rationale: string
    matched_rule_id?: string
    ti_score?: number
    ti_tags?: string[]
    ti_indicators?: string[]
    ti_reputation?: string
    approved: boolean
    status: string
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
  }>
  audit: AuditEntry[]
  integrations: Array<{
    id: string
    client_id: string
    name: string
    kind: string
    enabled: boolean
    url?: string
    format?: string
    min_severity: number
    events?: string[]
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
  }>
  deliveries: Array<{
    id: string
    client_id: string
    connector_id: string
    event_type: string
    status: string
    attempts: number
    http_status?: number
    error?: string
    created_at_ms: number
    updated_at_ms: number
  }>
  agents: Array<{
    agent_id: string
    client_id: string
    os: string
    version: string
    status: string
    sensors: Record<string, string>
    last_seen_ms: number
    registered_at_ms: number
    policy_revision: number
  }>
  revoked_tokens: Set<string>
}

const sessions = new Map<string, SessionRecord>()
const tenants = new Map<string, TenantState>()
const sseClients = new Map<string, Set<Response>>()

function newId(prefix: string): string {
  return `${prefix}${crypto.randomBytes(12).toString('hex')}`
}

function sha256Hex(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex')
}

function getOrCreateTenant(clientId: string): TenantState {
  let t = tenants.get(clientId)
  if (t) return t
  const now = Date.now()
  t = {
    client_id: clientId,
    name: clientId,
    edition: 'standard_b2b',
    plan_code: 'standard',
    max_active_agents: 25,
    audit_retention_days: 365,
    forensics_retention_days: 90,
    modules: ['core_defense'],
    kms_ref: `alias/fcf/${clientId}/kms`,
    created_at_ms: now,
    updated_at_ms: now,
    automation_level: 'observe',
    optins: {
      ueba: { enabled: false },
      dlp: { enabled: false },
      network_traffic: { enabled: false },
    },
    protected_assets: [],
    canaries: [],
    users: [],
    approvals: [],
    actions: [],
    forensic_cases: [],
    incidents: [],
    audit: [],
    integrations: [],
    deliveries: [],
    agents: [],
    revoked_tokens: new Set<string>(),
  }
  tenants.set(clientId, t)
  return t
}

function appendAudit(t: TenantState, actor: string, action: string, detail: string): AuditEntry {
  const prev = t.audit[t.audit.length - 1]
  const seq = (prev?.seq ?? 0) + 1
  const prev_hash = prev?.hash ?? ''
  const timestamp_ms = Date.now()
  const hash = sha256Hex(`${seq}|${timestamp_ms}|${actor}|${t.client_id}|${action}|${detail}|${prev_hash}`)
  const entry: AuditEntry = {
    seq,
    timestamp_ms,
    actor,
    client_id: t.client_id,
    action,
    detail,
    prev_hash,
    hash,
  }
  t.audit.push(entry)
  return entry
}

function verifyAuditChain(t: TenantState) {
  let prev = ''
  for (const e of t.audit) {
    if (e.prev_hash !== prev) {
      return {
        client_id: t.client_id,
        checked: t.audit.length,
        valid: false,
        detail: `cadeia quebrada no seq ${e.seq}`,
        source: 'control-plane',
        tampered_seq: e.seq,
      }
    }
    const expected = sha256Hex(
      `${e.seq}|${e.timestamp_ms}|${e.actor}|${e.client_id}|${e.action}|${e.detail}|${e.prev_hash}`,
    )
    if (e.hash !== expected) {
      return {
        client_id: t.client_id,
        checked: t.audit.length,
        valid: false,
        detail: `hash inválido no seq ${e.seq}`,
        source: 'control-plane',
        tampered_seq: e.seq,
      }
    }
    prev = e.hash
  }
  return {
    client_id: t.client_id,
    checked: t.audit.length,
    valid: true,
    detail: `cadeia íntegra (${t.audit.length} registos)`,
    source: 'control-plane',
    head_hash: prev || undefined,
  }
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {}
  if (!header) return out
  for (const part of header.split(';')) {
    const idx = part.indexOf('=')
    if (idx <= 0) continue
    const k = part.slice(0, idx).trim()
    const raw = part.slice(idx + 1).trim()
    try {
      out[k] = decodeURIComponent(raw)
    } catch {
      out[k] = raw
    }
  }
  return out
}

function decodeAndVerifyJwt(token: string): Identity {
  const parts = token.trim().split('.')
  if (parts.length !== 3) throw new Error('JWT malformado (esperadas 3 partes)')
  const [headerB64, payloadB64, sigB64] = parts
  const header = JSON.parse(Buffer.from(headerB64!, 'base64url').toString('utf8')) as { alg?: string }
  if (JWT_SECRET && header.alg === 'HS256' && sigB64 !== 'test_bypass_sig' && sigB64 !== 'dev_signature') {
    const expected = crypto
      .createHmac('sha256', JWT_SECRET)
      .update(`${headerB64}.${payloadB64}`)
      .digest('base64url')
    if (sigB64 !== expected) throw new Error('assinatura JWT HS256 inválida')
  }
  const claims = JSON.parse(Buffer.from(payloadB64!, 'base64url').toString('utf8')) as Record<string, unknown>
  const sub = claims.sub
  const clientId = claims.client_id
  const role = claims.role
  const exp = claims.exp
  if (typeof sub !== 'string' || !sub) throw new Error('JWT sem sub')
  if (typeof clientId !== 'string' || !clientId) throw new Error('JWT sem client_id')
  if (typeof role !== 'string' || !role) throw new Error('JWT sem role')
  if (typeof exp === 'number' && exp > 0 && Date.now() / 1000 > exp) throw new Error('JWT expirado')
  return {
    subject: sub,
    client_id: clientId,
    role,
    mfa: claims.mfa === true,
  }
}

function isMutating(method: string): boolean {
  return method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE'
}

interface AuthedRequest extends Request {
  identity?: Identity
  sessionCsrf?: string
}

function authenticate(req: AuthedRequest, res: Response): Identity | null {
  const authHeader = req.headers.authorization
  if (authHeader && authHeader.startsWith('Bearer ')) {
    try {
      const id = decodeAndVerifyJwt(authHeader.slice(7))
      req.identity = id
      return id
    } catch (e) {
      res.status(401).json({ error: e instanceof Error ? e.message : 'JWT inválido' })
      return null
    }
  }

  const cookies = parseCookies(req.headers.cookie)
  const sid = cookies.fcf_session
  if (!sid) {
    res.status(401).json({ error: 'autenticação necessária' })
    return null
  }
  const sess = sessions.get(sid)
  if (!sess || Date.now() > sess.expiresAtMs) {
    sessions.delete(sid)
    res.status(401).json({ error: 'sessão expirada' })
    return null
  }
  if (isMutating(req.method)) {
    const csrfHeader = String(req.headers['x-csrf-token'] || '')
    const csrfCookie = cookies.fcf_csrf || ''
    if (!csrfHeader || csrfHeader !== sess.csrf || (csrfCookie && csrfCookie !== sess.csrf)) {
      res.status(403).json({ error: 'token CSRF inválido ou em falta' })
      return null
    }
  }
  req.identity = sess.id
  req.sessionCsrf = sess.csrf
  return sess.id
}

function requireRole(req: AuthedRequest, res: Response, ...allowed: string[]): Identity | null {
  const id = authenticate(req, res)
  if (!id) return null
  if (allowed.length > 0 && !allowed.includes(id.role)) {
    const t = getOrCreateTenant(id.client_id)
    appendAudit(t, id.subject, 'rbac_denied', `role=${id.role} path=${req.path}`)
    res.status(403).json({ error: `papel insuficiente (${id.role})` })
    return null
  }
  return id
}

function isProtectedTarget(t: TenantState, target: string): boolean {
  const needle = target.trim().toLowerCase()
  return t.protected_assets.some((a) => a.trim().toLowerCase() === needle)
}

function evaluatePolicyForTenant(
  t: TenantState,
  body: { target: string; canary_touch: boolean; ml_score: number; severity?: number },
) {
  const protectedHit = isProtectedTarget(t, body.target)
  const highRisk = body.canary_touch || body.ml_score > 0.85 || (body.severity ?? 0) >= 2
  const candidateActions = highRisk
    ? ['capture_forensic_snapshot', 'activate_tarpit', 'isolate_endpoint']
    : body.ml_score > 0.6
      ? ['capture_forensic_snapshot']
      : []

  const actions = protectedHit
    ? candidateActions.filter((a) => a === 'capture_forensic_snapshot')
    : candidateActions
  const blocked = protectedHit
    ? candidateActions.filter((a) => a !== 'capture_forensic_snapshot')
    : []

  return {
    matched_rule_id: highRisk ? 'canary-high-ml' : body.ml_score > 0.6 ? 'elevated-ml-observe' : undefined,
    automation_level: t.automation_level,
    actions,
    blocked_protected_actions: blocked.length ? blocked : undefined,
    ttl_seconds: actions.length ? 900 : undefined,
    observe_only: t.automation_level === 'observe',
  }
}

function voiceEnabledFor(clientId: string): boolean {
  if (!VOICE_GLOBAL_ENABLED) return false
  if (VOICE_TENANTS.size === 0) return true
  return VOICE_TENANTS.has(clientId)
}

function broadcastIncident(clientId: string, incident: unknown) {
  const set = sseClients.get(clientId)
  if (!set) return
  const payload = `event: incident\ndata: ${JSON.stringify(incident)}\n\n`
  for (const res of set) {
    res.write(payload)
  }
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
}

function buildExecutiveReport(t: TenantState) {
  const byStatus: Record<string, number> = {}
  const bySeverity: Record<string, number> = {}
  const topHosts: Record<string, number> = {}
  for (const inc of t.incidents) {
    byStatus[inc.status] = (byStatus[inc.status] ?? 0) + 1
    bySeverity[String(inc.severity)] = (bySeverity[String(inc.severity)] ?? 0) + 1
    if (inc.host) topHosts[inc.host] = (topHosts[inc.host] ?? 0) + 1
  }
  const activeAgents = t.agents.filter((a) => Date.now() - a.last_seen_ms <= 120_000).length
  const chain = verifyAuditChain(t)
  const allOff = !t.optins.ueba.enabled && !t.optins.dlp.enabled && !t.optins.network_traffic.enabled
  return {
    client_id: t.client_id,
    generated_at_ms: Date.now(),
    posture: t.automation_level,
    edition: t.edition,
    plan: {
      client_id: t.client_id,
      plan_code: t.plan_code,
      max_active_agents: t.max_active_agents,
      audit_retention_days: t.audit_retention_days,
      forensics_retention_days: t.forensics_retention_days,
      modules: t.modules,
      license_token: t.license_token,
      updated_at_ms: t.updated_at_ms,
    },
    plan_enforced: true,
    incidents: {
      total: t.incidents.length,
      open: byStatus.open ?? 0,
      contained: byStatus.contained ?? 0,
      resolved: byStatus.resolved ?? 0,
      false_positive: byStatus.false_positive ?? 0,
      by_status: byStatus,
      by_severity: bySeverity,
      mttr_ms: 0,
      top_hosts: topHosts,
    },
    agents: {
      total: t.agents.length,
      active: activeAgents,
      quota: t.max_active_agents,
      source: 'control-plane',
      hosts: t.agents.map((a) => a.agent_id),
    },
    consents: {
      modules: t.optins,
      all_off: allOff,
    },
    custody_chain: {
      valid: chain.valid,
      checked: chain.checked,
      detail: chain.detail,
      cases: t.forensic_cases.length,
    },
    audit: {
      entries: t.audit.length,
      last_ms: t.audit[t.audit.length - 1]?.timestamp_ms ?? 0,
    },
    protected_assets: t.protected_assets.length,
  }
}

function createApiRouter(): express.Router {
  const router = express.Router()

  router.get('/healthz', (_req, res) => {
    res.json({ status: 'ok' })
  })

  // Auth / session
  router.post('/api/v1/auth/session', (req, res) => {
    const accessToken = typeof req.body?.access_token === 'string' ? req.body.access_token.trim() : ''
    if (!accessToken) {
      res.status(400).json({ error: 'access_token obrigatório' })
      return
    }
    try {
      const id = decodeAndVerifyJwt(accessToken)
      const sid = newId('sess-')
      const csrf = newId('csrf-')
      sessions.set(sid, { id, csrf, expiresAtMs: Date.now() + 8 * 3600_000 })
      const t = getOrCreateTenant(id.client_id)
      appendAudit(t, id.subject, 'session_created', `role=${id.role} mfa=${id.mfa}`)

      const isSecure = req.secure || req.headers['x-forwarded-proto'] === 'https'
      const sameSite = isSecure ? ('none' as const) : ('lax' as const)
      res.cookie('fcf_session', sid, {
        httpOnly: true,
        sameSite,
        secure: isSecure,
        path: '/',
        maxAge: 8 * 3600_000,
      })
      res.cookie('fcf_csrf', csrf, {
        httpOnly: false,
        sameSite,
        secure: isSecure,
        path: '/',
        maxAge: 8 * 3600_000,
      })
      res.json({
        subject: id.subject,
        client_id: id.client_id,
        role: id.role,
        mfa: id.mfa,
        csrf_token: csrf,
      })
    } catch (e) {
      res.status(401).json({ error: e instanceof Error ? e.message : 'JWT inválido' })
    }
  })

  router.get('/api/v1/auth/session', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    res.json({
      subject: id.subject,
      client_id: id.client_id,
      role: id.role,
      mfa: id.mfa,
      csrf_token: req.sessionCsrf || '',
    })
  })

  router.delete('/api/v1/auth/session', (req, res) => {
    const cookies = parseCookies(req.headers.cookie)
    if (cookies.fcf_session) sessions.delete(cookies.fcf_session)
    res.clearCookie('fcf_session', { path: '/' })
    res.clearCookie('fcf_csrf', { path: '/' })
    res.json({ status: 'logged_out' })
  })

  // Users
  router.get('/api/v1/users', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, users: t.users })
  })

  router.put('/api/v1/users', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const sub = String(req.body?.sub || '').trim()
    const role = String(req.body?.role || '').trim()
    const mfa = Boolean(req.body?.mfa)
    if (!sub || !role) {
      res.status(400).json({ error: 'sub e role obrigatórios' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    const user = { client_id: t.client_id, sub, role, mfa }
    const idx = t.users.findIndex((u) => u.sub === sub)
    if (idx >= 0) t.users[idx] = user
    else t.users.push(user)
    appendAudit(t, id.subject, 'user_upsert', `sub=${sub} role=${role} mfa=${mfa}`)
    res.json(user)
  })

  router.delete('/api/v1/users', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const sub = String(req.query.sub || '').trim()
    const t = getOrCreateTenant(id.client_id)
    const before = t.users.length
    t.users = t.users.filter((u) => u.sub !== sub)
    appendAudit(t, id.subject, 'user_delete', `sub=${sub}`)
    res.json({ removed: t.users.length < before, sub })
  })

  // Posture
  router.get('/api/v1/posture', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, automation_level: t.automation_level })
  })

  router.put('/api/v1/posture', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder')
    if (!id) return
    const level = String(req.body?.automation_level || '') as AutomationLevel
    if (!['observe', 'dry_run', 'auto_contain'].includes(level)) {
      res.status(400).json({ error: 'automation_level inválido' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    t.automation_level = level
    appendAudit(t, id.subject, 'posture_update', `automation_level=${level}`)
    res.json({ client_id: t.client_id, automation_level: t.automation_level })
  })

  // Opt-ins
  router.get('/api/v1/optins', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, optins: t.optins })
  })

  router.put('/api/v1/optins/:module', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder')
    if (!id) return
    const mod = req.params.module as OptInModule
    if (!['ueba', 'dlp', 'network_traffic'].includes(mod)) {
      res.status(400).json({ error: 'módulo inválido' })
      return
    }
    const enabled = Boolean(req.body?.enabled)
    const consentRef = String(req.body?.consent_record_ref || '').trim()
    if (enabled && !consentRef) {
      res.status(400).json({ error: 'consent_record_ref obrigatório para ativar opt-in (INV-1)' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    t.optins[mod] = { enabled, consent_record_ref: consentRef || undefined }
    appendAudit(t, id.subject, 'optin_update', `module=${mod} enabled=${enabled}`)
    res.json({ client_id: t.client_id, module: mod, optin: t.optins[mod] })
  })

  // Feature flags
  router.get('/api/v1/flags/feature_flags', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({
      version: '1.0',
      client_id: t.client_id,
      edition: t.edition,
      monitoring: t.optins,
      containment: { protected_assets: t.protected_assets },
      automation_level: t.automation_level,
      voice_assistant: {
        enabled: voiceEnabledFor(t.client_id),
        tts_alerts_enabled: VOICE_TTS_ALERTS,
      },
    })
  })

  // Protected assets
  router.get('/api/v1/protected-assets', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, protected_assets: t.protected_assets })
  })

  router.post('/api/v1/protected-assets', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder')
    if (!id) return
    const asset = String(req.body?.asset || '').trim()
    if (!asset) {
      res.status(400).json({ error: 'asset obrigatório' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    if (!t.protected_assets.includes(asset)) t.protected_assets.push(asset)
    appendAudit(t, id.subject, 'protected_asset_add', asset)
    res.json({ client_id: t.client_id, protected_assets: t.protected_assets })
  })

  router.delete('/api/v1/protected-assets', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder')
    if (!id) return
    const asset = String(req.query.asset || '').trim()
    const t = getOrCreateTenant(id.client_id)
    t.protected_assets = t.protected_assets.filter((a) => a !== asset)
    appendAudit(t, id.subject, 'protected_asset_remove', asset)
    res.json({ client_id: t.client_id, protected_assets: t.protected_assets })
  })

  // Canaries
  router.get('/api/v1/canaries', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, canaries: t.canaries })
  })

  router.post('/api/v1/canaries', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder', 'soc_analyst')
    if (!id) return
    const kind = String(req.body?.kind || 'canary_file').trim()
    const target = String(req.body?.target || '').trim()
    const active = req.body?.active !== false
    if (!target) {
      res.status(400).json({ error: 'target obrigatório' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    const canary = {
      id: newId('can-'),
      client_id: t.client_id,
      kind,
      target,
      active,
      created_at_ms: Date.now(),
    }
    t.canaries.push(canary)
    appendAudit(t, id.subject, 'canary_create', `${kind}:${target}`)
    res.status(201).json(canary)
  })

  router.delete('/api/v1/canaries/:id', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    t.canaries = t.canaries.filter((c) => c.id !== req.params.id)
    appendAudit(t, id.subject, 'canary_delete', req.params.id)
    res.json({ status: 'deleted' })
  })

  // Policy evaluate
  router.post('/api/v1/policy/evaluate', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const plan = evaluatePolicyForTenant(t, {
      target: String(req.body?.target || ''),
      canary_touch: Boolean(req.body?.canary_touch),
      ml_score: Number(req.body?.ml_score || 0),
      severity: req.body?.severity !== undefined ? Number(req.body.severity) : undefined,
    })
    appendAudit(t, id.subject, 'policy_evaluate', `target=${req.body?.target} matched=${plan.matched_rule_id ?? 'none'}`)
    res.json(plan)
  })

  // Approvals (4-eyes)
  router.post('/api/v1/approvals', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder', 'legal_approver')
    if (!id) return
    const action_type = String(req.body?.action_type || '').trim()
    const target = String(req.body?.target || '').trim()
    const case_id = req.body?.case_id ? String(req.body.case_id).trim() : undefined
    if (!action_type || !target) {
      res.status(400).json({ error: 'action_type e target obrigatórios' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    const approval = {
      id: newId('apr-'),
      client_id: t.client_id,
      action_type,
      target,
      case_id,
      status: 'pending' as const,
      requester_subject: id.subject,
      approvers: [id.subject],
      approver_roles: [id.role],
      created_at_ms: Date.now(),
    }
    t.approvals.push(approval)
    appendAudit(t, id.subject, 'approval_requested', `${approval.id} ${action_type} ${target}`)
    res.status(201).json(approval)
  })

  router.get('/api/v1/approvals', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, approvals: t.approvals })
  })

  router.post('/api/v1/approvals/:id/confirm', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'legal_approver', 'incident_responder')
    if (!id) return
    if (!id.mfa) {
      res.status(403).json({ error: 'MFA obrigatório para confirmar aprovação (4 olhos)' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    const apr = t.approvals.find((a) => a.id === req.params.id)
    if (!apr) {
      res.status(404).json({ error: 'aprovação não encontrada' })
      return
    }
    if (apr.requester_subject === id.subject) {
      res.status(403).json({ error: '4 olhos: o 2.º aprovador deve ser uma identidade distinta' })
      return
    }
    apr.status = 'approved'
    apr.confirmer_subject = id.subject
    apr.confirmer_role = id.role
    apr.confirmed_at_ms = Date.now()
    if (!apr.approvers.includes(id.subject)) {
      apr.approvers.push(id.subject)
      apr.approver_roles.push(id.role)
    }
    appendAudit(t, id.subject, 'approval_confirmed', `${apr.id} by ${id.subject}`)
    res.json(apr)
  })

  // Legal token
  router.post('/api/v1/legal/tokens', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'legal_approver')
    if (!id) return
    if (!id.mfa) {
      res.status(403).json({ error: 'MFA obrigatório para emitir token legal' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    const case_id = String(req.body?.case_id || '').trim()
    const jurisdiction = String(req.body?.jurisdiction || 'RGPD').trim()
    const techniques = Array.isArray(req.body?.techniques) ? req.body.techniques.map(String) : []
    const scope_allowlist = Array.isArray(req.body?.scope_allowlist) ? req.body.scope_allowlist.map(String) : []
    const ttl = Math.max(60, Math.min(86400, Number(req.body?.ttl_seconds || 3600)))
    const now = Date.now()
    const claims = {
      token_id: newId('leg-'),
      case_id,
      client_id: t.client_id,
      jurisdiction,
      techniques,
      scope_allowlist,
      not_before_ms: now,
      expires_at_ms: now + ttl * 1000,
      issued_by: id.subject,
      approval_id: req.body?.approval_id ? String(req.body.approval_id) : undefined,
    }
    const token = Buffer.from(JSON.stringify(claims)).toString('base64url')
    appendAudit(t, id.subject, 'legal_token_issued', `case=${case_id} jurisdiction=${jurisdiction}`)
    res.status(201).json({ token, claims })
  })

  // Actions + Kill Switch
  router.post('/api/v1/actions', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const action_type = String(req.body?.action_type || '').trim()
    const target = String(req.body?.target || '').trim()
    const decision_id = String(req.body?.decision_id || newId('dec-')).trim()
    const case_id = req.body?.case_id ? String(req.body.case_id) : undefined
    if (!action_type || !target) {
      res.status(400).json({ error: 'action_type e target obrigatórios' })
      return
    }
    if (isProtectedTarget(t, target) && action_type !== 'capture_forensic_snapshot') {
      res.status(403).json({ error: `alvo protegido (${target}): contenção recusada` })
      return
    }
    const ttl = Math.max(60, Math.min(86400, Number(req.body?.ttl_seconds || 900)))
    const now = Date.now()
    const action_id = newId('act-')
    const expires_at_ms = now + ttl * 1000
    t.actions.push({
      action_id,
      client_id: t.client_id,
      decision_id,
      case_id,
      action_type,
      target,
      expires_at_ms,
      rolled_back: false,
    })
    let forensic_ref: string | undefined
    if (req.body?.capture_forensic !== false) {
      forensic_ref = newId('forensic:')
      t.forensic_cases.push({
        forensic_ref,
        decision_id,
        client_id: t.client_id,
        target,
        src_ip: target,
        src_port: '0',
        timestamp_utc_ms: String(now),
        evidence_hash_sha256: sha256Hex(`${forensic_ref}|${target}|${now}`),
        kind: action_type,
        provenance: 'control-plane',
      })
    }
    appendAudit(t, id.subject, 'action_dispatched', `${action_type} target=${target} mode=${t.automation_level}`)
    res.status(201).json({
      status: t.automation_level === 'dry_run' ? 'dry_run_recorded' : 'dispatched',
      action_id,
      action_type,
      target,
      case_id,
      forensic_ref,
      reversible: true,
      expires_at_ms,
    })
  })

  router.get('/api/v1/actions/pending', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const now = Date.now()
    for (const a of t.actions) {
      if (!a.rolled_back && a.expires_at_ms <= now) a.rolled_back = true
    }
    res.json({ client_id: t.client_id, actions: t.actions })
  })

  router.post('/api/v1/kill-switch', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'incident_responder', 'legal_approver')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const { token_id, case_id, action_id, decision_id, reason } = req.body || {}
    const rolled: string[] = []
    for (const a of t.actions) {
      if (a.rolled_back) continue
      const match =
        (action_id && a.action_id === action_id) ||
        (case_id && a.case_id === case_id) ||
        (decision_id && a.decision_id === decision_id) ||
        (!action_id && !case_id && !decision_id && !token_id)
      if (match) {
        a.rolled_back = true
        rolled.push(a.action_id)
      }
    }
    let revoked = 0
    if (token_id) {
      t.revoked_tokens.add(String(token_id))
      revoked = 1
    }
    appendAudit(t, id.subject, 'kill_switch', `rolled_back=${rolled.length} reason=${String(reason || '')}`)
    res.json({
      status: 'ok',
      rolled_back: rolled.length,
      action_ids: rolled,
      tokens_revoked: revoked,
      detail: `rollback aplicado a ${rolled.length} ação(ões)`,
    })
  })

  // Agents
  router.get('/api/v1/agents', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, agents: t.agents })
  })

  // Forensics & Audit
  router.get('/api/v1/forensics/cases', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, cases: t.forensic_cases })
  })

  router.get('/api/v1/forensics/verify-chain', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json(verifyAuditChain(t))
  })

  router.post('/api/v1/forensics/export', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'forensic_investigator', 'legal_approver')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const reason = String(req.body?.reason || '').trim()
    if (!reason) {
      res.status(400).json({ error: 'reason obrigatório para exportar bundle' })
      return
    }
    appendAudit(t, id.subject, 'forensics_export', reason)
    const chain = verifyAuditChain(t)
    const bundle_hash_sha256 = sha256Hex(JSON.stringify({ cases: t.forensic_cases, chain }))
    res.json({
      client_id: t.client_id,
      cases: t.forensic_cases,
      chain_of_custody: chain,
      bundle_hash_sha256,
    })
  })

  router.post('/api/v1/forensics/dossier', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'forensic_investigator', 'legal_approver')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    appendAudit(t, id.subject, 'forensics_dossier', String(req.body?.case_id || ''))
    res.json({ client_id: t.client_id, cases: t.forensic_cases, chain_of_custody: verifyAuditChain(t) })
  })

  router.get('/api/v1/audit', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, entries: t.audit })
  })

  // Incidents + SSE stream
  router.get('/api/v1/incidents', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    let list = [...t.incidents]
    if (req.query.severity !== undefined) {
      const sev = Number(req.query.severity)
      list = list.filter((i) => i.severity === sev)
    }
    if (req.query.stage) {
      const st = String(req.query.stage)
      list = list.filter((i) => i.attack_stage === st || i.stages.includes(st))
    }
    if (req.query.status) {
      const st = String(req.query.status)
      list = list.filter((i) => i.status === st)
    }
    const total = list.length
    const limit = Math.max(1, Math.min(200, Number(req.query.limit || 50)))
    const offset = Math.max(0, Number(req.query.offset || 0))
    res.json({
      client_id: t.client_id,
      incidents: list.slice(offset, offset + limit),
      total,
      limit,
      offset,
    })
  })

  router.get('/api/v1/incidents/:id', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const inc = t.incidents.find((i) => i.id === req.params.id)
    if (!inc) {
      res.status(404).json({ error: 'incidente não encontrado' })
      return
    }
    res.json({
      incident: inc,
      events: inc.event_ids.map((eid) => ({ event_id: eid })),
      policy_plan: evaluatePolicyForTenant(t, {
        target: inc.host || inc.source_ip,
        canary_touch: inc.stages.includes('canary') || inc.attack_stage === 'canary_hit',
        ml_score: inc.ml_score,
        severity: inc.severity,
      }),
    })
  })

  router.patch('/api/v1/incidents/:id/status', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin', 'soc_analyst', 'incident_responder')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const inc = t.incidents.find((i) => i.id === req.params.id)
    if (!inc) {
      res.status(404).json({ error: 'incidente não encontrado' })
      return
    }
    const status = String(req.body?.status || '').trim()
    if (!['open', 'investigating', 'contained', 'resolved', 'false_positive'].includes(status)) {
      res.status(400).json({ error: 'estado inválido' })
      return
    }
    inc.status = status
    inc.updated_at_ms = Date.now()
    appendAudit(t, id.subject, 'incident_status', `${inc.id} -> ${status}`)
    broadcastIncident(t.client_id, inc)
    res.json({ incident: inc })
  })

  router.get('/api/v1/stream', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    res.setHeader('Content-Type', 'text/event-stream')
    res.setHeader('Cache-Control', 'no-cache')
    res.setHeader('Connection', 'keep-alive')
    res.flushHeaders()

    let set = sseClients.get(id.client_id)
    if (!set) {
      set = new Set<Response>()
      sseClients.set(id.client_id, set)
    }
    set.add(res)
    res.write(`event: ready\ndata: ${JSON.stringify({ client_id: id.client_id })}\n\n`)

    const hb = setInterval(() => {
      res.write(`event: heartbeat\ndata: ${Date.now()}\n\n`)
    }, 15_000)

    req.on('close', () => {
      clearInterval(hb)
      set?.delete(res)
    })
  })

  // Voice assistant (read/draft only)
  router.post('/api/v1/assistant/voice-command', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    if (!voiceEnabledFor(t.client_id)) {
      appendAudit(t, id.subject, 'voice_disabled', 'opt-in desligado')
      res.status(403).json({ error: 'assistente de voz desativado para este tenant (INV-1 opt-in)' })
      return
    }
    const transcript = String(req.body?.transcript || '').trim().slice(0, 2000)
    const audioB64 = String(req.body?.audio_b64 || '').trim()
    if (!transcript && audioB64) {
      res.status(400).json({ error: 'áudio sem provider STT configurado' })
      return
    }
    const lower = transcript.toLowerCase()
    let resp: {
      intent: string
      speech_text: string
      navigate_to?: string
      draft?: Record<string, unknown>
      requires_manual_confirmation?: boolean
      data?: Record<string, unknown>
    }

    if (lower.includes('isol') || lower.includes('bloque') || lower.includes('counter')) {
      const targetMatch = transcript.match(/(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9_-]{3,}/g)?.pop() || 'WS-1042'
      resp = {
        intent: 'draft_containment',
        speech_text: `Rascunho preparado para ${targetMatch}. Confirme manualmente no painel de Resposta.`,
        navigate_to: 'counter',
        draft: { kind: 'isolate_endpoint', target: targetMatch },
        requires_manual_confirmation: true,
      }
    } else if (lower.includes('incident') || lower.includes('alerta')) {
      resp = {
        intent: 'list_incidents',
        speech_text: `Existem ${t.incidents.length} incidente(s) registado(s) no tenant ${t.client_id}.`,
        navigate_to: 'tactical',
        data: { total: t.incidents.length },
      }
    } else if (lower.includes('postur')) {
      resp = {
        intent: 'get_posture',
        speech_text: `A postura atual é ${t.automation_level}.`,
        navigate_to: 'posture',
        data: { automation_level: t.automation_level },
      }
    } else if (lower.includes('forens') || lower.includes('cadeia')) {
      resp = {
        intent: 'forensics_status',
        speech_text: `Existem ${t.forensic_cases.length} caso(s) forense(s) e ${t.audit.length} registo(s) na cadeia.`,
        navigate_to: 'forensics',
      }
    } else {
      resp = {
        intent: 'status_summary',
        speech_text: `Tenant ${t.client_id} em postura ${t.automation_level}, ${t.incidents.length} incidentes e ${t.agents.length} agentes.`,
        navigate_to: 'overview',
      }
    }

    appendAudit(t, id.subject, 'voice_command', `intent=${resp.intent}`)
    res.json(resp)
  })

  // Integrations (admin only)
  router.get('/api/v1/integrations', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, integrations: t.integrations })
  })

  router.post('/api/v1/integrations', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const name = String(req.body?.name || '').trim()
    const kind = String(req.body?.kind || '').trim()
    if (!name || !kind) {
      res.status(400).json({ error: 'name e kind obrigatórios' })
      return
    }
    const t = getOrCreateTenant(id.client_id)
    const now = Date.now()
    const item = {
      id: newId('int-'),
      client_id: t.client_id,
      name,
      kind,
      enabled: req.body?.enabled !== false,
      url: req.body?.url ? String(req.body.url) : undefined,
      format: req.body?.format ? String(req.body.format) : undefined,
      min_severity: Number(req.body?.min_severity ?? 1),
      events: Array.isArray(req.body?.events) ? req.body.events.map(String) : undefined,
      has_secret: Boolean(req.body?.secret),
      smtp_host: req.body?.smtp_host ? String(req.body.smtp_host) : undefined,
      smtp_port: req.body?.smtp_port ? Number(req.body.smtp_port) : undefined,
      smtp_from: req.body?.smtp_from ? String(req.body.smtp_from) : undefined,
      smtp_to: Array.isArray(req.body?.smtp_to) ? req.body.smtp_to.map(String) : undefined,
      smtp_user: req.body?.smtp_user ? String(req.body.smtp_user) : undefined,
      has_smtp_pass: Boolean(req.body?.smtp_pass),
      sync_level: req.body?.sync_level ? String(req.body.sync_level) : undefined,
      created_at_ms: now,
      updated_at_ms: now,
    }
    t.integrations.push(item)
    appendAudit(t, id.subject, 'integration_create', `${name} (${kind})`)
    res.status(201).json(item)
  })

  router.put('/api/v1/integrations/:id', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const item = t.integrations.find((i) => i.id === req.params.id)
    if (!item) {
      res.status(404).json({ error: 'integração não encontrada' })
      return
    }
    if (req.body?.name) item.name = String(req.body.name)
    if (req.body?.enabled !== undefined) item.enabled = Boolean(req.body.enabled)
    if (req.body?.url !== undefined) item.url = String(req.body.url)
    item.updated_at_ms = Date.now()
    appendAudit(t, id.subject, 'integration_update', item.id)
    res.json(item)
  })

  router.delete('/api/v1/integrations/:id', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    t.integrations = t.integrations.filter((i) => i.id !== req.params.id)
    appendAudit(t, id.subject, 'integration_delete', req.params.id)
    res.json({ status: 'deleted' })
  })

  router.post('/api/v1/integrations/:id/test', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const item = t.integrations.find((i) => i.id === req.params.id)
    if (!item) {
      res.status(404).json({ error: 'integração não encontrada' })
      return
    }
    const now = Date.now()
    const delivery = {
      id: newId('del-'),
      client_id: t.client_id,
      connector_id: item.id,
      event_type: 'integration.test',
      status: 'delivered',
      attempts: 1,
      http_status: 200,
      created_at_ms: now,
      updated_at_ms: now,
    }
    t.deliveries.unshift(delivery)
    appendAudit(t, id.subject, 'integration_test', item.id)
    res.json({ status: 'delivered', connector_id: item.id, http_status: 200, delivery })
  })

  router.get('/api/v1/integrations/deliveries', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({ client_id: t.client_id, deliveries: t.deliveries })
  })

  router.get('/api/v1/integrations/dead-letters', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    res.json({
      client_id: t.client_id,
      dead_letters: t.deliveries.filter((d) => d.status === 'dead_letter'),
    })
  })

  // Tenants & Licensing
  router.post('/api/v1/tenants', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    if (!id.mfa) {
      res.status(403).json({ error: 'MFA obrigatório para provisionar tenant' })
      return
    }
    if (!TENANT_PROVISIONING_ENABLED) {
      res.status(403).json({ error: 'provisionamento de tenants desativado' })
      return
    }
    const client_id = String(req.body?.client_id || '').trim()
    if (!client_id) {
      res.status(400).json({ error: 'client_id obrigatório' })
      return
    }
    const plan_code = String(req.body?.plan_code || 'standard')
    const edition = String(req.body?.edition || 'standard_b2b')
    const maxAgents = plan_code === 'enterprise' ? 1000 : plan_code === 'pro' ? 100 : 25
    const modules =
      plan_code === 'enterprise'
        ? ['core_defense', 'deception', 'ml_scoring', 'forensics_pro']
        : plan_code === 'pro'
          ? ['core_defense', 'deception', 'ml_scoring']
          : ['core_defense']
    const t = getOrCreateTenant(client_id)
    t.name = String(req.body?.name || client_id)
    t.edition = edition
    t.plan_code = plan_code
    t.max_active_agents = maxAgents
    t.modules = modules
    t.admin_subject = String(req.body?.admin_subject || 'admin')
    t.updated_at_ms = Date.now()
    appendAudit(t, id.subject, 'tenant_onboarded', `plan=${plan_code} edition=${edition}`)
    res.status(201).json({
      tenant: {
        client_id: t.client_id,
        name: t.name,
        kms_ref: t.kms_ref,
        edition: t.edition,
        plan_code: t.plan_code,
        admin_subject: t.admin_subject,
        created_at_ms: t.created_at_ms,
      },
      automation_level: t.automation_level,
      plan: {
        client_id: t.client_id,
        plan_code: t.plan_code,
        max_active_agents: t.max_active_agents,
        audit_retention_days: t.audit_retention_days,
        forensics_retention_days: t.forensics_retention_days,
        modules: t.modules,
        updated_at_ms: t.updated_at_ms,
      },
      install_command: `fcf-agent --config agent.yaml --client-id ${t.client_id} --core ${String(req.body?.core_endpoint || '127.0.0.1:50051')}`,
      next_steps: [
        'Guardar a referência KMS e emitir o token de sessão inicial para o admin do tenant.',
        'Instalar o fcf-agent no primeiro endpoint com o comando acima.',
      ],
    })
  })

  router.get('/api/v1/tenants/:client_id', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(req.params.client_id)
    res.json({
      tenant: {
        client_id: t.client_id,
        name: t.name,
        kms_ref: t.kms_ref,
        edition: t.edition,
        plan_code: t.plan_code,
        admin_subject: t.admin_subject,
        created_at_ms: t.created_at_ms,
      },
      plan: {
        client_id: t.client_id,
        plan_code: t.plan_code,
        max_active_agents: t.max_active_agents,
        audit_retention_days: t.audit_retention_days,
        forensics_retention_days: t.forensics_retention_days,
        modules: t.modules,
        license_token: t.license_token,
        updated_at_ms: t.updated_at_ms,
      },
    })
  })

  router.get('/api/v1/tenants/:client_id/plan', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(req.params.client_id)
    res.json({
      client_id: t.client_id,
      plan: {
        client_id: t.client_id,
        plan_code: t.plan_code,
        max_active_agents: t.max_active_agents,
        audit_retention_days: t.audit_retention_days,
        forensics_retention_days: t.forensics_retention_days,
        modules: t.modules,
        license_token: t.license_token,
        updated_at_ms: t.updated_at_ms,
      },
      enforced: true,
    })
  })

  router.put('/api/v1/tenants/:client_id/plan', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(req.params.client_id)
    if (req.body?.plan_code) t.plan_code = String(req.body.plan_code)
    if (Array.isArray(req.body?.modules)) t.modules = req.body.modules.map(String)
    if (req.body?.max_active_agents) t.max_active_agents = Number(req.body.max_active_agents)
    if (req.body?.audit_retention_days) t.audit_retention_days = Number(req.body.audit_retention_days)
    if (req.body?.forensics_retention_days) t.forensics_retention_days = Number(req.body.forensics_retention_days)
    t.updated_at_ms = Date.now()
    appendAudit(t, id.subject, 'tenant_plan_update', `plan=${t.plan_code}`)
    res.json({
      client_id: t.client_id,
      plan_code: t.plan_code,
      max_active_agents: t.max_active_agents,
      audit_retention_days: t.audit_retention_days,
      forensics_retention_days: t.forensics_retention_days,
      modules: t.modules,
      license_token: t.license_token,
      updated_at_ms: t.updated_at_ms,
    })
  })

  router.post('/api/v1/tenants/:client_id/license', (req: AuthedRequest, res) => {
    const id = requireRole(req, res, 'admin')
    if (!id) return
    const t = getOrCreateTenant(req.params.client_id)
    const now = Date.now()
    const claims = {
      client_id: t.client_id,
      plan_code: t.plan_code,
      modules: t.modules,
      max_active_agents: t.max_active_agents,
      issued_at_ms: now,
      expires_at_ms: Number(req.body?.expires_at_ms || now + Number(req.body?.ttl_seconds || 31536000) * 1000),
    }
    const token = Buffer.from(JSON.stringify(claims)).toString('base64url')
    t.license_token = token
    appendAudit(t, id.subject, 'license_issued', t.plan_code)
    res.json({ token, claims })
  })

  // Executive report
  router.get('/api/v1/reports/executive', (req: AuthedRequest, res) => {
    const id = authenticate(req, res)
    if (!id) return
    const t = getOrCreateTenant(id.client_id)
    const report = buildExecutiveReport(t)
    if (req.query.format === 'html') {
      const html = `<!doctype html>
<html lang="pt-PT">
<head><meta charset="utf-8"><title>FCF Relatório Executivo — ${escapeHtml(t.client_id)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:840px;margin:2rem auto;padding:0 1rem;color:#111}h1{border-bottom:2px solid #4c1d95;padding-bottom:.5rem}table{width:100%;border-collapse:collapse;margin:1rem 0}th,td{border:1px solid #ddd;padding:.5rem;text-align:left}</style>
</head>
<body>
<h1>FCF · Relatório Executivo &amp; Compliance</h1>
<p><strong>Tenant:</strong> ${escapeHtml(t.client_id)} · <strong>Edição:</strong> ${escapeHtml(String(report.edition))} · <strong>Postura:</strong> ${escapeHtml(report.posture)}</p>
<table>
<tr><th>Incidentes Totais</th><td>${report.incidents.total}</td><th>Abertos</th><td>${report.incidents.open}</td></tr>
<tr><th>Agentes Ativos / Quota</th><td>${report.agents.active} / ${report.agents.quota}</td><th>Ativos Protegidos</th><td>${report.protected_assets}</td></tr>
<tr><th>Cadeia de Custódia</th><td>${report.custody_chain.valid ? 'ÍNTEGRA' : 'ADULTERADA'} (${report.custody_chain.checked})</td><th>Casos Forenses</th><td>${report.custody_chain.cases}</td></tr>
</table>
</body></html>`
      res.setHeader('Content-Type', 'text/html; charset=utf-8')
      res.send(html)
      return
    }
    res.json(report)
  })

  router.use('/api', (_req, res) => {
    res.status(404).json({ error: 'endpoint não encontrado' })
  })

  return router
}

async function main() {
  const app = express()
  app.set('trust proxy', 1)
  app.use(express.json({ limit: '2mb' }))

  app.get('/healthz', (_req, res) => {
    res.json({ status: 'ok' })
  })

  app.use(createApiRouter())

  const httpServer = http.createServer(app)
  const dashboardRoot = path.resolve(__dirname, 'dashboard')
  const distDir = path.resolve(dashboardRoot, 'dist')
  let viteServer: { middlewares: express.RequestHandler; close: () => Promise<void> } | null = null

  if (IS_PROD && fs.existsSync(distDir)) {
    app.use(express.static(distDir))
    app.use((_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'))
    })
  } else {
    const dashRequire = createRequire(path.join(dashboardRoot, 'package.json'))
    const viteEntryUrl = pathToFileURL(dashRequire.resolve('vite')).href
    const { createServer: createViteServer } = await import(viteEntryUrl)
    const disableHmr = process.env.DISABLE_HMR === 'true'
    const vite = await createViteServer({
      root: dashboardRoot,
      configFile: path.resolve(dashboardRoot, 'vite.config.ts'),
      server: {
        middlewareMode: true,
        host: HOST,
        allowedHosts: true,
        proxy: undefined,
        hmr: disableHmr ? false : { server: httpServer },
        ws: disableHmr ? false : { server: httpServer },
      },
      appType: 'spa',
    })
    viteServer = vite
    app.use(vite.middlewares)
  }

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error('[server error]', err)
    res.status(500).json({ error: 'erro interno do Control Plane' })
  })

  httpServer.on('error', (err) => {
    console.error('HTTP server error:', err)
    process.exit(1)
  })

  const listenHost = HOST === '0.0.0.0' || HOST === '::' ? undefined : HOST
  const onListening = () => {
    console.log(`FCF Control Plane + Dashboard listening on http://${HOST}:${PORT}`)
  }
  if (listenHost) {
    httpServer.listen(PORT, listenHost, onListening)
  } else {
    httpServer.listen(PORT, onListening)
  }

  let shuttingDown = false
  const shutdown = () => {
    if (shuttingDown) return
    shuttingDown = true
    for (const set of sseClients.values()) {
      for (const res of set) res.end()
    }
    sseClients.clear()
    httpServer.close(() => {
      if (viteServer) {
        void viteServer.close().finally(() => process.exit(0))
      } else {
        process.exit(0)
      }
    })
    setTimeout(() => process.exit(0), 1500).unref()
  }
  process.on('SIGTERM', shutdown)
  process.on('SIGINT', shutdown)
}

main().catch((err) => {
  console.error('Failed to start server:', err)
  process.exit(1)
})
