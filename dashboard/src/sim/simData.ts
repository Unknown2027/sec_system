/**
 * Dados de SIMULAÇÃO (modo dry_run visual). Nunca são apresentados como
 * produção: a UI marca cada ecrã com "SIMULAÇÃO". Servem para exercitar
 * os fluxos (timeline, XAI, ledger, forensics) sem ligar à API real.
 */
import type {
  AgentInfo,
  AuditEntry,
  Canary,
  ChainVerifyResult,
  ForensicCase,
  PendingAction,
  PolicyPlan,
} from '../api/types'

export interface SimIncidentStage {
  stage: string
  label: string
  atMs: number
  detail: string
  ttps: string[]
}

export interface SimIncident {
  id: string
  title: string
  severity: 'INFO' | 'WARNING' | 'CRITICAL'
  client_id: string
  source_ip: string
  ml_score: number
  rationale: string
  ttps: string[]
  attack_stage: string
  approved: boolean
  matched_rule: string | null
  stages: SimIncidentStage[]
}

const now = Date.now()
const min = 60_000

export const SIM_INCIDENTS: SimIncident[] = [
  {
    id: 'inc-sim-0001',
    title: 'Canary acionado + score ML elevado',
    severity: 'CRITICAL',
    client_id: 'simulation-tenant',
    source_ip: '203.0.113.44',
    ml_score: 0.93,
    rationale:
      'score=0.93 (UEBA: comportamento fora do baseline do utilizador; '
      + 'DLP: leitura de ficheiro canary; rede: beaconing C2 periódico). '
      + 'Regra canary-high-ml: canary_touch=true && ml_score>0.85 -> '
      + 'capture_forensic_snapshot + activate_tarpit + isolate_endpoint [stage=initial-access, ttps=T1189,TA0001]',
    ttps: ['T1189', 'TA0001', 'T1048'],
    attack_stage: 'initial-access',
    approved: true,
    matched_rule: 'canary-high-ml',
    stages: [
      { stage: 'scan', label: 'Reconhecimento / Scan', atMs: now - 42 * min, detail: 'Varredura de portas ao perímetro (203.0.113.44)', ttps: ['TA0043'] },
      { stage: 'initial-access', label: 'Acesso inicial', atMs: now - 31 * min, detail: 'Exploração de serviço exposto', ttps: ['T1189'] },
      { stage: 'lateral-movement', label: 'Movimento lateral', atMs: now - 18 * min, detail: 'SMB entre hosts internos', ttps: ['TA0008'] },
      { stage: 'canary', label: 'Canary tocado', atMs: now - 9 * min, detail: 'Leitura de canary file (token de deception)', ttps: ['T1005'] },
      { stage: 'command-and-control', label: 'C2', atMs: now - 4 * min, detail: 'Beaconing periódico para IP externo', ttps: ['TA0011'] },
    ],
  },
  {
    id: 'inc-sim-0002',
    title: 'Exfiltração suspeita (DLP)',
    severity: 'WARNING',
    client_id: 'simulation-tenant',
    source_ip: '198.51.100.23',
    ml_score: 0.61,
    rationale:
      'score=0.61 (DLP: volume de saída acima do percentil 99; sem canary). '
      + 'Abaixo do limiar 0.85 da regra canary-high-ml: apenas monitorização [stage=exfiltration, ttps=T1048,TA0010]',
    ttps: ['T1048', 'TA0010'],
    attack_stage: 'exfiltration',
    approved: false,
    matched_rule: null,
    stages: [
      { stage: 'exfiltration', label: 'Exfiltração', atMs: now - 12 * min, detail: 'Upload incomum para destino externo', ttps: ['T1048'] },
    ],
  },
]

export const SIM_CANARIES: Canary[] = [
  { id: 'can-sim-1', client_id: 'simulation-tenant', kind: 'canary_file', target: '\\\\DC01\\Financeiro\\salarios_2026.xlsx', active: true, created_at_ms: now - 86400000 },
  { id: 'can-sim-2', client_id: 'simulation-tenant', kind: 'canary_token', target: 'honeytoken:aws-key-sim', active: true, created_at_ms: now - 43200000 },
  { id: 'can-sim-3', client_id: 'simulation-tenant', kind: 'tarpit_port', target: '10.0.0.25:2323', active: true, created_at_ms: now - 21600000 },
  { id: 'can-sim-4', client_id: 'simulation-tenant', kind: 'honeypot', target: '10.0.0.30:22', active: false, created_at_ms: now - 7200000 },
]

export const SIM_LEDGER: PendingAction[] = [
  {
    action_id: 'act-sim-100', client_id: 'simulation-tenant', decision_id: 'dec-sim-1',
    action_type: 'isolate_endpoint', target: 'WS-1042', expires_at_ms: now + 12 * min, rolled_back: false,
  },
  {
    action_id: 'act-sim-101', client_id: 'simulation-tenant', decision_id: 'dec-sim-1', case_id: 'CASE-2026-07',
    action_type: 'fingerprint_attacker_infra', target: '203.0.113.44', expires_at_ms: now + 55 * min, rolled_back: false,
  },
  {
    action_id: 'act-sim-102', client_id: 'simulation-tenant', decision_id: 'dec-sim-0',
    action_type: 'block_ip', target: '198.51.100.23', expires_at_ms: now - 5 * min, rolled_back: true,
  },
]

export const SIM_FORENSIC_CASES: ForensicCase[] = [
  {
    forensic_ref: 'forensic:sim-0001', decision_id: 'dec-sim-1', client_id: 'simulation-tenant',
    target: 'WS-1042', src_ip: '203.0.113.44', src_port: '51823',
    timestamp_utc_ms: String(now - 9 * min),
    evidence_hash_sha256: '9f2c1b4a8e3d5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcd',
  },
  {
    forensic_ref: 'forensic:sim-0002', decision_id: 'dec-sim-2', client_id: 'simulation-tenant',
    target: 'DC01', src_ip: '198.51.100.23', src_port: '44321',
    timestamp_utc_ms: String(now - 12 * min),
    evidence_hash_sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcde0',
  },
]

export const SIM_CHAIN: ChainVerifyResult = {
  client_id: 'simulation-tenant',
  checked: 7,
  valid: true,
  detail: 'cadeia recomputada sobre 7 registos do tenant simulation-tenant (SIMULAÇÃO)',
}

export const SIM_AUDIT: AuditEntry[] = SIM_INCIDENTS.flatMap((inc, i) =>
  inc.stages.map((st, j) => ({
    seq: i * 10 + j + 1,
    timestamp_ms: st.atMs,
    actor: 'fcf-core (sim)',
    client_id: inc.client_id,
    action: inc.approved ? 'action_dry_run_recorded' : 'policy_evaluate',
    detail: `${st.label}: ${st.detail} [${inc.id}]`,
    prev_hash: j === 0 ? '' : 'sim-prev',
    hash: `sim-hash-${inc.id}-${j}`,
  })),
)

export const SIM_POLICY_PLAN: PolicyPlan = {
  matched_rule_id: 'canary-high-ml',
  automation_level: 'dry_run',
  actions: ['capture_forensic_snapshot', 'activate_tarpit', 'isolate_endpoint'],
  ttl_seconds: 900,
  observe_only: false,
}

export const SIM_PROTECTED = ['dc01', 'erp-financeiro', '10.0.0.10']

/** Agentes de SIMULAÇÃO (inventário inventado apenas para o ecrã Agentes). */
export const SIM_AGENTS: AgentInfo[] = [
  {
    agent_id: 'agent-sim-01', client_id: 'simulation-tenant', os: 'linux', version: '0.1.0-sim',
    status: 'online',
    sensors: { ueba: 'enabled', dlp: 'disabled', network_traffic: 'enabled', deception: 'enabled' },
    last_seen_ms: now - 5_000, registered_at_ms: now - 86400000, policy_revision: 7,
  },
  {
    agent_id: 'agent-sim-02', client_id: 'simulation-tenant', os: 'windows', version: '0.1.0-sim',
    status: 'degraded',
    sensors: { ueba: 'blocked_consent', dlp: 'enabled', network_traffic: 'disabled', deception: 'disabled' },
    last_seen_ms: now - 42 * min, registered_at_ms: now - 43200000, policy_revision: 5,
  },
  {
    agent_id: 'agent-sim-03', client_id: 'simulation-tenant', os: 'linux', version: '0.1.0-sim',
    status: 'offline',
    sensors: { ueba: 'disabled', dlp: 'disabled', network_traffic: 'disabled', deception: 'disabled' },
    last_seen_ms: now - 3 * 86400000, registered_at_ms: now - 2 * 86400000, policy_revision: 3,
  },
]
