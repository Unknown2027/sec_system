import { describe, expect, it } from 'vitest'
import type { Approval, ForensicCase, LegalTokenClaims } from '../api/types'
import {
  buildAttribution, canaryLabel, fourEyesReady, goldenTrio, ispAlertText,
  isCounterOffensive, layersFor, parseList, scoreTone, severityTone,
  stageIndex, STAGE_ORDER, tokenExpired,
} from './domain'

const approvalOf = (approvers: string[]): Approval => ({
  id: 'appr-1',
  client_id: 'tenant-a',
  action_type: 'fingerprint_attacker_infra',
  target: '203.0.113.44',
  // Por defeito: approved com requester=approvers[0], confirmer=approvers[1].
  status: 'approved',
  requester_subject: approvers[0] ?? '',
  confirmer_subject: approvers[1],
  confirmer_role: approvers[1] ? 'legal_approver' : undefined,
  approvers,
  approver_roles: approvers.map(() => 'legal_approver'),
  created_at_ms: 1,
})

const claimsOf = (expiresAtMs: number): LegalTokenClaims => ({
  token_id: 'ltok-1',
  case_id: 'CASE-2026-07',
  client_id: 'tenant-a',
  jurisdiction: 'RGPD',
  techniques: ['fingerprint_attacker_infra'],
  scope_allowlist: ['203.0.113.0/24'],
  not_before_ms: 0,
  expires_at_ms: expiresAtMs,
})

const caseOf: ForensicCase = {
  forensic_ref: 'forensic:2026-001',
  decision_id: 'dec-42',
  client_id: 'tenant-a',
  target: 'WS-1042',
  src_ip: '203.0.113.44',
  src_port: '51823',
  timestamp_utc_ms: '1754000000000',
  evidence_hash_sha256: 'abc123',
}

describe('layersFor', () => {
  it('observe expõe só camadas 1 e 4', () => {
    expect(layersFor('observe')).toEqual([
      'Camada 1 · Defesa Passiva',
      'Camada 4 · Perícia',
    ])
  })

  it('dry_run acrescenta Deception, mas não contenção nem gate jurídico', () => {
    const layers = layersFor('dry_run')
    expect(layers).toContain('Camada 2 · Deception')
    expect(layers.join(' ')).not.toContain('Contenção')
    expect(layers.join(' ')).not.toContain('Gate Jurídico')
  })

  it('auto_contain expõe contenção e Active Response com Gate Jurídico', () => {
    const layers = layersFor('auto_contain')
    expect(layers).toHaveLength(5)
    expect(layers).toContain('Camada 3 · Contenção')
    expect(layers).toContain('Camada 3 · Active Response (Gate Jurídico)')
  })
})

describe('kill-chain / tons', () => {
  it('stageIndex respeita a ordem e trata estágios desconhecidos no fim', () => {
    expect(stageIndex('scan')).toBe(0)
    expect(stageIndex('canary')).toBeLessThan(stageIndex('impact'))
    expect(stageIndex('desconhecido')).toBe(STAGE_ORDER.length)
  })

  it('severityTone e scoreTone aplicam os limiares da regra (0.85)', () => {
    expect(severityTone('CRITICAL')).toBe('danger')
    expect(severityTone('WARNING')).toBe('warn')
    expect(severityTone('INFO')).toBe('ok')
    expect(scoreTone(0.86)).toBe('danger')
    expect(scoreTone(0.85)).toBe('warn')
    expect(scoreTone(0.51)).toBe('warn')
    expect(scoreTone(0.5)).toBe('ok')
  })
})

describe('contra-ofensiva / 4 olhos / token', () => {
  it('isCounterOffensive só é verdade para as 3 técnicas externas', () => {
    expect(isCounterOffensive('fingerprint_attacker_infra')).toBe(true)
    expect(isCounterOffensive('trace_c2_origin')).toBe(true)
    expect(isCounterOffensive('active_countermeasure')).toBe(true)
    expect(isCounterOffensive('block_ip')).toBe(false)
    expect(isCounterOffensive('isolate_endpoint')).toBe(false)
  })

  it('fourEyesReady exige 2 aprovadores distintos', () => {
    expect(fourEyesReady(null)).toBe(false)
    expect(fourEyesReady(approvalOf([]))).toBe(false)
    expect(fourEyesReady(approvalOf(['a@org']))).toBe(false)
    expect(fourEyesReady(approvalOf(['a@org', 'a@org']))).toBe(false)
    expect(fourEyesReady(approvalOf(['a@org', 'b@org']))).toBe(true)
  })

  it('fourEyesReady rejeita pending e auto-confirmação (requester==confirmer)', () => {
    const pending = { ...approvalOf(['a@org', 'b@org']), status: 'pending' as const }
    expect(fourEyesReady(pending)).toBe(false)
    const selfConfirmed = {
      ...approvalOf(['a@org', 'b@org']),
      confirmer_subject: 'a@org',
    }
    expect(fourEyesReady(selfConfirmed)).toBe(false)
  })

  it('tokenExpired deteta expiração e aceita null', () => {
    expect(tokenExpired(null)).toBe(false)
    expect(tokenExpired(claimsOf(Date.now() - 1000))).toBe(true)
    expect(tokenExpired(claimsOf(Date.now() + 60_000))).toBe(false)
  })

  it('parseList separa por vírgula/quebras de linha e ignora vazios', () => {
    expect(parseList('a, b\nc,, \n d ')).toEqual(['a', 'b', 'c', 'd'])
  })
})

describe('canaries e forensics', () => {
  it('canaryLabel mapeia os tipos conhecidos', () => {
    expect(canaryLabel('canary_file')).toBe('Canary file')
    expect(canaryLabel('honeypot')).toBe('Honeypot')
    expect(canaryLabel('tarpit_port')).toContain('tarpit')
    expect(canaryLabel('outro')).toBe('Canary')
  })

  it('goldenTrio formata (src_ip, src_port, timestamp_utc_ms)', () => {
    expect(goldenTrio(caseOf)).toBe('(203.0.113.44, 51823, 1754000000000)')
  })

  it('ispAlertText inclui referência, decisão, trio, hash e pedido CGNAT', () => {
    const text = ispAlertText(caseOf)
    expect(text).toContain('forensic:2026-001')
    expect(text).toContain('dec-42')
    expect(text).toContain('(203.0.113.44, 51823, 1754000000000)')
    expect(text).toContain('abc123')
    expect(text).toContain('CGNAT')
  })

  it('campos do store Rust (incident/provenance/kind/simulation) não quebram o DTO', () => {
    const rustCase: ForensicCase = {
      ...caseOf,
      incident_id: 'inc-7',
      evidence_ids: ['evidence:1111'],
      provenance: 'deception',
      kind: 'log',
      evidence_hash_sha512: 'd'.repeat(128),
      simulation: true,
    }
    expect(goldenTrio(rustCase)).toBe('(203.0.113.44, 51823, 1754000000000)')
    expect(ispAlertText(rustCase)).toContain('abc123')
  })

  it('buildAttribution cruza contexto interno/externo com fallbacks honestos', () => {
    const r = buildAttribution(
      caseOf,
      { internal_ip: '', mac_address: '', host: '', user_account: '' },
      { src_ip: '', src_port: '', timestamp_utc_ms: '', asn: '', abuse_contact: '', opsec_hints: [] },
    )
    expect(r.internal.internal_ip).toBe('WS-1042')
    expect(r.internal.mac_address).toContain('sem MAC')
    expect(r.external.src_ip).toBe('203.0.113.44')
    expect(r.external.src_port).toBe('51823')
    expect(r.external.asn).toContain('pendente')
    expect(r.external.abuse_contact).toContain('ASN')
  })
})
