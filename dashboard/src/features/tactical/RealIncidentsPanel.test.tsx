import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { RealIncidentsPanel } from './RealIncidentsPanel'
import type { Incident } from '../../api/types'

const mk = (over: Partial<Incident> = {}): Incident => ({
  id: 'inc-crit',
  client_id: 'tenant-a',
  title: 'Cadeia em WS-1042',
  severity: 2,
  severity_label: 'CRITICAL',
  attack_stage: 'canary_hit',
  stages: ['recon', 'canary_hit'],
  ttps: ['T1110'],
  ml_score: 0.93,
  rationale: 'canary tocado com score alto',
  matched_rule_id: 'canary-high-ml',
  approved: true,
  status: 'open',
  host: 'WS-1042',
  source_ip: '',
  event_ids: ['e1', 'e2'],
  decision_ids: ['d2'],
  decision_id: 'd2',
  first_seen_ms: 1000,
  last_seen_ms: 3000,
  created_at_ms: 1000,
  updated_at_ms: 3000,
  ...over,
})

function panel(incidents: Incident[], selected: Incident | null) {
  return render(
    <RealIncidentsPanel
      incidents={incidents}
      total={incidents.length}
      selected={selected}
      onSelect={() => undefined}
      streamLive
      onReload={() => undefined}
      filters={{
        severity: '', stage: '', status: '',
        onSeverity: () => undefined, onStage: () => undefined, onStatus: () => undefined,
      }}
      page={0}
      pageSize={20}
      onPage={() => undefined}
      patchStatus="investigating"
      onPatchStatus={() => undefined}
      patchBusy={false}
      patchError={null}
      onApplyStatus={() => undefined}
    />,
  )
}

describe('RealIncidentsPanel (Prompt 4)', () => {
  it('renderiza incidente real com XAI, TTPs e estágios', () => {
    const inc = mk()
    panel([inc], inc)
    expect(screen.getByText(/Cadeia em WS-1042/)).toBeInTheDocument()
    expect(screen.getByText('canary tocado com score alto')).toBeInTheDocument()
    expect(screen.getByText('T1110')).toBeInTheDocument()
    expect(screen.getAllByText('CRITICAL').length).toBeGreaterThan(0)
    expect(screen.getByText(/2 evento\(s\) correlacionado\(s\)/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Ler resumo XAI/ })).toBeInTheDocument()
  })

  it('renderiza Threat Intelligence agregada quando presente (Prompt 7)', () => {
    const inc = mk({ ti_score: 0.92, ti_tags: ['c2', 'rat'], ti_indicators: ['203.0.113.9'], ti_reputation: 'malicious' })
    panel([inc], inc)
    expect(screen.getByText('Threat Intelligence')).toBeInTheDocument()
    expect(screen.getByText('TI: malicious')).toBeInTheDocument()
    expect(screen.getByText(/score 0\.92/)).toBeInTheDocument()
    expect(screen.getByText('c2')).toBeInTheDocument()
    expect(screen.getByText(/203\.0\.113\.9/)).toBeInTheDocument()
  })

  it('não mostra secção TI sem dados TI', () => {
    const inc = mk()
    panel([inc], inc)
    expect(screen.queryByText('Threat Intelligence')).toBeNull()
  })

  it('não mostra incidentes simulados nem de outro tenant', () => {
    const inc = mk()
    panel([inc], inc)
    expect(screen.queryByText(/SIM-/)).toBeNull()
    expect(screen.queryByText(/Segredo B/)).toBeNull()
  })

  it('chama onApplyStatus ao atualizar a triagem', () => {
    const onApplyStatus = vi.fn()
    const inc = mk()
    render(
      <RealIncidentsPanel
        incidents={[inc]} total={1} selected={inc}
        onSelect={() => undefined} streamLive={false} onReload={() => undefined}
        filters={{ severity: '', stage: '', status: '', onSeverity: () => undefined, onStage: () => undefined, onStatus: () => undefined }}
        page={0} pageSize={20} onPage={() => undefined}
        patchStatus="investigating" onPatchStatus={() => undefined}
        patchBusy={false} patchError={null} onApplyStatus={onApplyStatus}
      />,
    )
    fireEvent.click(screen.getByRole('button', { name: /Atualizar estado/ }))
    expect(onApplyStatus).toHaveBeenCalledTimes(1)
  })
})
