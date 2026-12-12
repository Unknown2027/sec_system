/**
 * Lógica pura do domínio SOC (sem React), testável isoladamente:
 * camadas por nível de automação, estágios kill-chain, scores,
 * trio anti-CGNAT, alerta ISP e construção de atribuição.
 */
import type { Approval, AutomationLevel, ForensicCase, LegalTokenClaims } from '../api/types'

export function layersFor(level: AutomationLevel): string[] {
  switch (level) {
    case 'observe':
      return ['Camada 1 · Defesa Passiva', 'Camada 4 · Perícia']
    case 'dry_run':
      return ['Camada 1 · Defesa Passiva', 'Camada 2 · Deception', 'Camada 4 · Perícia']
    case 'auto_contain':
      return [
        'Camada 1 · Defesa Passiva',
        'Camada 2 · Deception',
        'Camada 3 · Contenção',
        'Camada 3 · Active Response (Gate Jurídico)',
        'Camada 4 · Perícia',
      ]
  }
}

export const STAGE_ORDER = [
  'scan', 'initial-access', 'execution', 'persistence', 'defense-evasion',
  'lateral-movement', 'canary', 'command-and-control', 'exfiltration', 'impact',
] as const

export function stageIndex(stage: string): number {
  const i = (STAGE_ORDER as readonly string[]).indexOf(stage)
  return i >= 0 ? i : STAGE_ORDER.length
}

export function severityTone(s: string): 'danger' | 'warn' | 'ok' | 'neutral' {
  if (s === 'CRITICAL') return 'danger'
  if (s === 'WARNING') return 'warn'
  return 'ok'
}

export function scoreTone(score: number): 'danger' | 'warn' | 'ok' | 'neutral' {
  if (score > 0.85) return 'danger'
  if (score > 0.5) return 'warn'
  return 'ok'
}

export const COUNTER_TECHNIQUES = [
  'fingerprint_attacker_infra',
  'trace_c2_origin',
  'active_countermeasure',
] as const

export const CONTAINMENT_ACTIONS = [
  'block_ip',
  'block_host',
  'isolate_endpoint',
  'kill_and_quarantine',
  'activate_tarpit',
  'capture_forensic_snapshot',
] as const

export function isCounterOffensive(action: string): boolean {
  return (COUNTER_TECHNIQUES as readonly string[]).includes(action)
}

export function fourEyesReady(approval: Approval | null): boolean {
  if (!approval) return false
  // Só conta como pronto se o servidor marcou approved COM 2 identidades
  // distintas (requester != confirmer). Lista local nunca basta.
  if (approval.status !== 'approved') return false
  if (!approval.requester_subject || !approval.confirmer_subject) return false
  if (approval.requester_subject === approval.confirmer_subject) return false
  const distinct = new Set(approval.approvers.filter(Boolean))
  return distinct.size >= 2
}

export function tokenExpired(claims: LegalTokenClaims | null): boolean {
  return !!claims && claims.expires_at_ms <= Date.now()
}

export function parseList(text: string): string[] {
  return text.split(/[\n,]/).map((s) => s.trim()).filter(Boolean)
}

export function canaryLabel(kind: string): string {
  switch (kind) {
    case 'canary_file': return 'Canary file'
    case 'canary_token': return 'Canary token'
    case 'honeypot': return 'Honeypot'
    case 'tarpit_port': return 'Porta armadilhada / tarpit'
    default: return 'Canary'
  }
}

/** Trio de Ouro anti-CGNAT: (src_ip, src_port, timestamp_utc_ms). */
export function goldenTrio(c: Pick<ForensicCase, 'src_ip' | 'src_port' | 'timestamp_utc_ms'>): string {
  return `(${c.src_ip}, ${c.src_port}, ${c.timestamp_utc_ms})`
}

export function ispAlertText(c: ForensicCase): string {
  return [
    'ALERTA URGENTE DE PRESERVAÇÃO DE LOGS (ISP)',
    '------------------------------------------',
    `Referência forense: ${c.forensic_ref}`,
    `Decisão associada: ${c.decision_id}`,
    `Trio anti-CGNAT (src_ip, src_port, timestamp_utc_ms): ${goldenTrio(c)}`,
    `Hash de evidência SHA-256: ${c.evidence_hash_sha256}`,
    `Alvo interno: ${c.target}`,
    '',
    'Solicita-se a preservação imediata dos registos CGNAT/NAT correspondentes',
    'ao trio acima (portas efémeras partilhadas entre clientes).',
    'Por favor confirmar receção e prazo de conservação.',
  ].join('\n')
}

export interface InternalContext {
  internal_ip: string
  mac_address: string
  host: string
  user_account: string
}

export interface ExternalContext {
  src_ip: string
  src_port: string
  timestamp_utc_ms: string
  asn: string
  abuse_contact: string
  opsec_hints: string[]
}

export function buildAttribution(
  c: ForensicCase,
  internal: InternalContext,
  external: ExternalContext,
): { internal: InternalContext; external: ExternalContext } {
  return {
    internal: {
      internal_ip: c.target,
      mac_address: internal.mac_address || '— (sem MAC registado)',
      host: internal.host || '—',
      user_account: internal.user_account || '—',
    },
    external: {
      src_ip: c.src_ip,
      src_port: c.src_port,
      timestamp_utc_ms: c.timestamp_utc_ms,
      asn: external.asn || '— (enriquecimento pendente)',
      abuse_contact: external.abuse_contact || '— (consultar base ASN)',
      opsec_hints: external.opsec_hints,
    },
  }
}
