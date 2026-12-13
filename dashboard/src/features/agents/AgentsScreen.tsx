import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import type { AgentInfo } from '../../api/types'
import { Badge, Banner, EmptyState, GhostButton, Panel, SimulationTag, Spinner } from '../../components/ui'
import { fmtAgo, fmtMs } from '../../lib/format'
import { useSession } from '../../session/sessionContext'
import { SIM_AGENTS } from '../../sim/simData'

/** Limiar de "online" por heartbeat recente (2× intervalo típico de 30s). */
const ONLINE_WINDOW_MS = 120_000

function derivedStatus(a: AgentInfo): { label: string; tone: 'ok' | 'warn' | 'danger' | 'neutral' } {
  const age = Date.now() - a.last_seen_ms
  if (a.last_seen_ms > 0 && age <= ONLINE_WINDOW_MS) return { label: 'online', tone: 'ok' }
  if (a.status === 'degraded') return { label: 'degradado', tone: 'warn' }
  if (a.last_seen_ms > 0) return { label: 'offline', tone: 'danger' }
  return { label: a.status || 'desconhecido', tone: 'neutral' }
}

function sensorBadge(state: string | undefined) {
  switch (state) {
    case 'enabled': return <Badge tone="ok">enabled</Badge>
    case 'blocked_consent': return <Badge tone="danger">blocked_consent</Badge>
    case 'disabled': return <Badge tone="neutral">disabled</Badge>
    default: return <Badge tone="neutral">{state ?? '—'}</Badge>
  }
}

export function AgentsScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [loading, setLoading] = useState(!sim)
  const [error, setError] = useState<string | null>(null)
  const [agents, setAgents] = useState<AgentInfo[]>(sim ? SIM_AGENTS : [])
  const [mountedAt] = useState(() => Date.now())

  const load = useCallback(async () => {
    if (sim || !identity) return
    try {
      const r = await api.listAgents(identity)
      setAgents(r.agents)
      setLoading(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao carregar agentes')
      setLoading(false)
    }
  }, [identity, sim])

  useEffect(() => {
    let cancelled = false
    void (async () => { if (!cancelled) await load() })()
    return () => { cancelled = true }
  }, [load])

  const online = agents.filter((a) => derivedStatus(a).label === 'online').length

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-lg font-black">Agentes · Inventário e Saúde</h1>
        {sim ? <SimulationTag /> : null}
      </div>
      {error ? <Banner tone="warn">Control Plane: {error}</Banner> : null}
      {loading ? <Spinner label="A carregar agentes registados no Core…" /> : null}

      <Panel
        title="Agentes registados (RegisterAgent / AgentHeartbeat)"
        subtitle="Cada agente regista-se no arranque e envia heartbeat periódico com o estado dos sensores e a revisão de política aplicada."
        actions={sim ? <SimulationTag /> : (!sim ? (
          <GhostButton type="button" onClick={() => void load()} disabled={loading}>Recarregar</GhostButton>
        ) : undefined)}
      >
        <p className="mb-2 text-xs text-muted">
          {agents.length} agente(s) registado(s) · {online} online(s) (heartbeat nos últimos 2min)
          {sim ? ' — dados de SIMULAÇÃO, não refletem agentes reais.' : ''}
        </p>
        {agents.length === 0 && !loading ? (
          <EmptyState
            title="Nenhum agente registado"
            hint="Arranca um fcf-agent com o client_id deste tenant; ele regista-se automaticamente no Core."
          />
        ) : (
          <div className="max-h-64 overflow-auto">
            <table className="w-full text-left text-sm">
              <thead className="sticky top-0 bg-panel/90 text-xs uppercase text-muted">
                <tr>
                  <th className="pb-2 pr-3">Agente</th>
                  <th className="pb-2 pr-3">OS / Versão</th>
                  <th className="pb-2 pr-3">Saúde</th>
                  <th className="pb-2 pr-3">Sensores</th>
                  <th className="pb-2 pr-3">Último contacto</th>
                  <th className="pb-2">Política (rev.)</th>
                </tr>
              </thead>
              <tbody>
                {agents.map((a) => {
                  const s = derivedStatus(a)
                  return (
                    <tr key={a.agent_id} className="border-t border-edge/60 align-top">
                      <td className="py-2 pr-3">
                        <span className="font-mono text-xs text-slate-200">{a.agent_id}</span>
                        <div className="text-[11px] text-muted">{a.client_id}</div>
                      </td>
                      <td className="py-2 pr-3 text-xs text-muted">{a.os || '—'} · {a.version || '—'}</td>
                      <td className="py-2 pr-3"><Badge tone={s.tone}>{s.label}</Badge></td>
                      <td className="py-2 pr-3">
                        <div className="flex flex-wrap gap-1">
                          {Object.entries(a.sensors ?? {}).map(([name, state]) => (
                            <span key={name} className="inline-flex items-center gap-1 text-[11px] text-muted">
                              {name} {sensorBadge(state)}
                            </span>
                          ))}
                          {Object.keys(a.sensors ?? {}).length === 0 ? <span className="text-muted">—</span> : null}
                        </div>
                      </td>
                      <td className="py-2 pr-3 text-xs text-muted">
                        {fmtMs(a.last_seen_ms)} <span className="text-muted">({fmtAgo(a.last_seen_ms)})</span>
                      </td>
                      <td className="py-2 font-mono text-xs">r{a.policy_revision}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-2 text-[11px] text-muted">
          Registado desde {agents.length ? fmtMs(Math.min(...agents.map((a) => a.registered_at_ms || mountedAt))) : '—'} ·
          {' '}estados: <span className="text-ok">enabled</span> / disabled / <span className="text-danger">blocked_consent</span> (sem opt-in válido — INV-1).
        </p>
      </Panel>
    </div>
  )
}
