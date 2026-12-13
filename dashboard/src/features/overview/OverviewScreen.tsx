import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import { Banner, EmptyState, SimulationTag, Spinner } from '../../components/ui'
import { useSession } from '../../session/sessionContext'
import { sceneStore } from '../../hooks/sceneStore'

type Tone = 'ok' | 'warn' | 'danger' | 'neutral' | 'accent'
interface CardData { label: string; value: string | number; tone: Tone; hint?: string }

function tagClass(tone: Tone): string {
  if (tone === 'ok' || tone === 'accent') return 'fcf-tag fcf-tag--ok'
  if (tone === 'warn') return 'fcf-tag fcf-tag--warn'
  if (tone === 'danger') return 'fcf-tag fcf-tag--bad'
  return 'fcf-tag fcf-tag--none'
}

function tagLabel(tone: Tone): string {
  if (tone === 'ok') return 'OK'
  if (tone === 'warn') return 'ATENÇÃO'
  if (tone === 'danger') return 'CRÍTICO'
  if (tone === 'accent') return 'ATIVO'
  return '—'
}

export function OverviewScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [cards, setCards] = useState<CardData[]>([])

  useEffect(() => {
    window.dispatchEvent(new CustomEvent('dream-loading', { detail: { screen: 'overview', loading } }))
  }, [loading])
  useEffect(() => {
    if (error && !sim) sceneStore.publish('danger', `Control Plane: ${error} — verifica JWT, rede e tenant.`)
  }, [error, sim])

  const fetchCards = useCallback(async () => {
    if (sim || !identity) {
      return [] as CardData[]
    }
    const [healthRes, flagsRes, canariesRes, optInsRes, protectedRes, auditRes, forensicRes, incidentsRes] =
      await Promise.all([
        api.health(identity),
        api.getFeatureFlags(identity),
        api.getCanaries(identity),
        api.getOptIns(identity),
        api.getProtected(identity),
        api.audit(identity),
        api.forensicCases(identity),
        api.listIncidents(identity, { limit: 200 }).catch(() => ({ incidents: [], total: 0 })),
      ])

    const health = healthRes?.status === 'ok' ? 'online' : 'offline'
    const canaryCount = (canariesRes as { canaries: { id: string }[] }).canaries?.length ?? 0
    const optIns = (optInsRes as { optins: Record<string, { enabled: boolean }> }).optins ?? {}
    const optInEnabled = Object.values(optIns).filter((o) => o.enabled).length
    const protectedAssets = (protectedRes as { protected_assets: string[] }).protected_assets?.length ?? 0
    const auditEntries = (auditRes as { entries: { seq: number }[] }).entries?.length ?? 0
    const forensicCases = (forensicRes as { cases: unknown[] }).cases?.length ?? 0
    const automationLevel = (flagsRes as { automation_level?: string }).automation_level ?? 'observe'
    const incidentList = ((incidentsRes as { incidents?: Array<{ severity: number; status: string }> }).incidents) ?? []
    const incidentTotal = (incidentsRes as { total?: number }).total ?? incidentList.length
    if (incidentTotal > 0) sceneStore.pulseIncident()
    const criticalOpen = incidentList.filter(
      (i) => i.severity === 2 && (i.status === 'open' || i.status === 'investigating'),
    ).length

    return [
      { label: 'Control Plane', value: health === 'online' ? 'ONLINE' : 'OFFLINE', tone: health === 'online' ? 'ok' : 'danger', hint: 'GET /healthz' },
      { label: 'Postura', value: automationLevel, tone: automationLevel === 'auto_contain' ? 'danger' : automationLevel === 'dry_run' ? 'warn' : 'ok', hint: 'automation_level' },
      { label: 'Incidentes', value: incidentTotal, tone: criticalOpen > 0 ? 'danger' : incidentTotal > 0 ? 'warn' : 'ok', hint: `${criticalOpen} críticos abertos` },
      { label: 'Canaries', value: canaryCount, tone: canaryCount > 0 ? 'accent' : 'neutral', hint: 'Cyber deception' },
      { label: 'Opt-ins', value: optInEnabled, tone: optInEnabled > 0 ? 'accent' : 'warn', hint: 'UEBA / DLP / Rede' },
      { label: 'Ativos Protegidos', value: protectedAssets, tone: protectedAssets > 0 ? 'ok' : 'warn', hint: 'Contenção bloqueada' },
      { label: 'Auditoria', value: auditEntries, tone: auditEntries > 50 ? 'warn' : 'ok', hint: 'Registos na cadeia' },
      { label: 'Casos Forenses', value: forensicCases, tone: forensicCases > 0 ? 'accent' : 'neutral', hint: 'Cadeia de custódia' },
      { label: 'Modo de Dados', value: 'REAL', tone: 'accent', hint: `tenant ${identity.clientId}` },
    ] satisfies CardData[]
  }, [identity, sim])

  const loadAll = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const next = await fetchCards()
      setCards(next)
    } catch (e) {
      const msg = e instanceof Error ? e.message : 'Erro ao carregar visão geral'
      setError(msg)
    } finally {
      setLoading(false)
    }
  }, [fetchCards])

  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const next = await fetchCards()
        if (!cancelled) {
          setCards(next)
          setError(null)
        }
      } catch (e) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : 'Erro ao carregar visão geral')
        }
      } finally {
        if (!cancelled) setLoading(false)
      }
    })()
    return () => { cancelled = true }
  }, [fetchCards])

  return (
    <div className="space-y-4">
      <h1 className="sr-only">Visão Geral do SOC</h1>

      {error ? <Banner tone="danger">Control Plane: {error} — verifica JWT, rede e tenant.</Banner> : null}
      {loading ? <Spinner label="A carregar indicadores…" /> : null}

      {sim ? (
        <>
          <EmptyState
            title="Sem dados reais"
            hint="Esta secção ligará ao Control Plane real."
          />
          <div className="fcf-strip">
            <SimulationTag />
            <span className="text-[var(--fcf-mut)]">
              Navega pelas abas em baixo para explorar kill-chain, canaries, ledger e perícia sintética.
            </span>
          </div>
        </>
      ) : (
        <>
          <div className="fcf-metrics">
            {cards.map((c, i) => (
              <article key={i} className="fcf-metric">
                <header className="fcf-metric-head">
                  <span>{c.label}</span>
                  <span className={tagClass(c.tone)}>{tagLabel(c.tone)}</span>
                </header>
                <div className="fcf-value">
                  {typeof c.value === 'number' ? c.value.toLocaleString('pt-PT') : c.value}
                </div>
                {c.hint ? <p className="fcf-desc">{c.hint}</p> : null}
              </article>
            ))}
          </div>

          <div className="fcf-strip">
            <span>Control Plane <span className="font-mono text-cyan-200">/api/v1</span> sincronizado para o tenant <span className="font-mono">{identity?.clientId}</span>.</span>
            <button type="button" onClick={() => void loadAll()} className="fcf-link" disabled={loading}>
              Atualizar indicadores
            </button>
          </div>
        </>
      )}
    </div>
  )
}
