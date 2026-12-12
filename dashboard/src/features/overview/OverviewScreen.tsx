import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import {
  Badge, Banner, EmptyState, GhostButton, Panel, PrimaryButton,
  SimulationTag, Spinner,
} from '../../components/ui'
import { useSession } from '../../session/sessionContext'
import { sceneStore } from '../../hooks/sceneStore'

type Tone = 'ok' | 'warn' | 'danger' | 'neutral' | 'accent'
interface CardData { label: string; value: string | number; tone: Tone; hint?: string }

export function OverviewScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cards, setCards] = useState<CardData[]>([])
  const [healthStatus, setHealthStatus] = useState<'online' | 'offline' | 'unknown'>('unknown')

  // Olho Onírico: publica loading/erros para o humor + toasts (sem mudar lógica).
  useEffect(() => {
    window.dispatchEvent(new CustomEvent('dream-loading', { detail: { screen: 'overview', loading } }))
  }, [loading])
  useEffect(() => {
    if (error && !sim) sceneStore.publish('danger', `Control Plane: ${error} — verifica JWT, rede e tenant.`)
  }, [error, sim])

  const loadAll = useCallback(async () => {
    if (sim || !identity) {
      setCards([])
      setHealthStatus('unknown')
      setLoading(false)
      return
    }

    setLoading(true)
    setError(null)
    try {
      const [healthRes, flagsRes, canariesRes, optInsRes, protectedRes, auditRes, forensicRes, incidentsRes] =
        await Promise.all([
          api.health(identity),
          api.getFeatureFlags(identity),
          api.getCanaries(identity),
          api.getOptIns(identity),
          api.getProtected(identity),
          api.audit(identity),
          api.forensicCases(identity),
          // Prompt 4: feed real tolerante a falha (contagens a zero se indisponível).
          api.listIncidents(identity, { limit: 200 }).catch(() => ({ incidents: [], total: 0 })),
        ])

      const health = healthRes?.status === 'ok' ? 'online' : 'offline'
      setHealthStatus(health)

      const canaryCount = (canariesRes as { canaries: { id: string }[] }).canaries?.length ?? 0
      const optIns = (optInsRes as { optins: Record<string, { enabled: boolean }> }).optins ?? {}
      const optInEnabled = Object.values(optIns).filter((o) => o.enabled).length
      const protectedAssets = (protectedRes as { protected_assets: string[] }).protected_assets?.length ?? 0
      const auditEntries = (auditRes as { entries: { seq: number }[] }).entries?.length ?? 0
      const forensicCases = (forensicRes as { cases: unknown[] }).cases?.length ?? 0
      const automationLevel = (flagsRes as { automation_level?: string }).automation_level ?? 'observe'
      const incidentList = ((incidentsRes as { incidents?: Array<{ severity: number; status: string }> }).incidents) ?? []
      const incidentTotal = (incidentsRes as { total?: number }).total ?? incidentList.length
      // Olho Onírico: cada evento real cria um pico de frequência no chão.
      if (incidentTotal > 0) sceneStore.pulseIncident()
      const criticalOpen = incidentList.filter(
        (i) => i.severity === 2 && (i.status === 'open' || i.status === 'investigating'),
      ).length

      setCards([
        { label: 'Control Plane', value: health === 'online' ? 'ONLINE' : 'OFFLINE', tone: health === 'online' ? 'ok' : 'danger', hint: 'GET /healthz' },
        { label: 'Modo de Dados', value: mode === 'real' ? 'REAL' : 'SIMULAção', tone: mode === 'real' ? 'accent' : 'warn', hint: mode === 'real' ? 'API real' : 'dry_run visual' },
        { label: 'Postura', value: automationLevel, tone: automationLevel === 'auto_contain' ? 'danger' : automationLevel === 'dry_run' ? 'warn' : 'ok', hint: 'automation_level' },
        { label: 'Auditoria', value: auditEntries, tone: auditEntries > 50 ? 'warn' : 'ok', hint: 'GET /api/v1/audit' },
        { label: 'Canaries', value: canaryCount, tone: canaryCount > 0 ? 'accent' : 'neutral', hint: 'GET /api/v1/canaries' },
        { label: 'Opt-ins', value: optInEnabled, tone: optInEnabled > 0 ? 'accent' : 'warn', hint: 'GET /api/v1/optins' },
        { label: 'Ativos Protegidos', value: protectedAssets, tone: protectedAssets > 0 ? 'ok' : 'warn', hint: 'GET /api/v1/protected-assets' },
        { label: 'Casos Forenses', value: forensicCases, tone: forensicCases > 0 ? 'accent' : 'neutral', hint: 'GET /api/v1/forensics/cases' },
        { label: 'Incidentes (feed)', value: incidentTotal, tone: criticalOpen > 0 ? 'danger' : incidentTotal > 0 ? 'warn' : 'ok', hint: 'GET /api/v1/incidents' },
        { label: 'Críticos Abertos', value: criticalOpen, tone: criticalOpen > 0 ? 'danger' : 'ok', hint: 'severity=2 · open/investigating' },
      ])
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Erro ao carregar visão geral'
      setError(msg)
      setHealthStatus('offline')
    } finally {
      setLoading(false)
    }
  }, [identity, sim, mode])

  useEffect(() => {
    let c = false
    loadAll().then(() => { if (!c) setLoading(false) })
    return () => { c = true }
  }, [loadAll])

  function MetricCard({ label, value, tone, hint }: CardData) {
    return (
      <article className="rounded-2xl border border-edge bg-panel p-4 shadow-lg shadow-black/20">
        <header className="mb-2 flex items-start justify-between gap-2">
          <h3 className="text-xs font-bold uppercase tracking-wide text-muted">{label}</h3>
          {hint ? <span className="whitespace-nowrap text-[10px] text-muted">{hint}</span> : null}
        </header>
        <div className="flex items-end justify-between gap-2">
          <span className="truncate text-2xl font-black text-slate-100">{typeof value === 'number' ? value.toLocaleString('pt-PT') : value}</span>
          <Badge tone={tone}>{tone === 'ok' ? 'OK' : tone === 'warn' ? 'ATENÇÃO' : tone === 'danger' ? 'CRÍTICO' : tone === 'accent' ? 'ATIVO' : '—'}</Badge>
        </div>
      </article>
    )
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-xl font-black">Visão Geral do SOC</h1>
        <div className="flex items-center gap-2">
          {sim ? <SimulationTag /> : null}
          <Badge tone={healthStatus === 'online' ? 'ok' : healthStatus === 'offline' ? 'danger' : 'neutral'}>
            {healthStatus === 'online' ? 'ONLINE' : healthStatus === 'offline' ? 'OFFLINE' : 'A verificar…'}
          </Badge>
          <Badge tone={mode === 'real' ? 'accent' : 'warn'}>{mode === 'real' ? 'REAL' : 'SIMULAÇÃO'}</Badge>
        </div>
      </div>
      {error && <Banner tone="danger">Control Plane: {error} — verifica JWT, rede e tenant.</Banner>}
      {loading && <Spinner label="A carregar indicadores…" />}
      {sim ? (
        <Panel title="Visão Geral" subtitle="Em modo SIMULAÇÃO não há ligação à API real." actions={<SimulationTag />}>
          <EmptyState title="Sem dados reais" hint="Em modo SIMULAÇÃO os indicadores reais não são consultados. Muda para REAL para ver o feed de incidentes (telemetry.correlated/decisions) e os restantes indicadores do Control Plane." />
        </Panel>
      ) : (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-5 lg:grid-cols-5">
          {cards.map((c, i) => <MetricCard key={i} {...c} />)}
        </div>
      )}
      <Panel title="Ações Rápidas" actions={sim ? <SimulationTag /> : undefined}>
        <div className="flex flex-wrap gap-2">
          <PrimaryButton type="button" onClick={() => void loadAll()} disabled={loading}>Atualizar indicadores</PrimaryButton>
          <GhostButton type="button" onClick={() => void loadAll()} disabled={loading}>Recarregar</GhostButton>
        </div>
      </Panel>
      <Panel title="Detalhes Técnicos (Debug)" actions={sim ? <SimulationTag /> : undefined}>
        <div className="mt-3 max-h-64 overflow-auto rounded-lg border border-edge bg-ink p-3 text-xs font-mono text-slate-400">
          <pre>{JSON.stringify(cards, null, 2)}</pre>
        </div>
      </Panel>
    </div>
  )
}
