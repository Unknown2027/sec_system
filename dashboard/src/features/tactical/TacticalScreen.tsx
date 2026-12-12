import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import { RealIncidentsPanel } from './RealIncidentsPanel'
import type { AuditEntry, PolicyPlan } from '../../api/types'
import {
  Badge, Banner, EmptyState, Field, GhostButton, Panel, PrimaryButton, Select,
  SimulationTag, Spinner, TextInput,
} from '../../components/ui'
import { fmtAgo, fmtMs } from '../../lib/format'
import { severityTone, stageIndex, STAGE_ORDER } from '../../lib/domain'
import { useSession } from '../../session/sessionContext'
import { SIM_AUDIT, SIM_INCIDENTS, SIM_POLICY_PLAN } from '../../sim/simData'
import type { SimIncident } from '../../sim/simData'
import type { Incident, IncidentFilters } from '../../api/types'

// Prompt 4: incidentes reais são um tipo separado de SimIncident — a
// simulação continua estritamente isolada a SIM_INCIDENTS.
type IncidentView = Incident

function ScoreBar({ score }: { score: number }) {
  const pct = Math.max(0, Math.min(100, Math.round(score * 100)))
  return (
    <div className="min-w-28">
      <div className="flex items-center justify-between text-[11px] text-muted">
        <span>ML score</span>
        <span className="font-mono font-bold text-slate-200">{score.toFixed(2)}</span>
      </div>
      <div className="mt-1 h-2 overflow-hidden rounded-full bg-panel-2" role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
        <div
          className={score > 0.85 ? 'h-full bg-danger' : score > 0.5 ? 'h-full bg-warn' : 'h-full bg-ok'}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  )
}

function KillChain({ incident }: { incident: SimIncident }) {
  const maxIdx = Math.max(...incident.stages.map((s) => stageIndex(s.stage)))
  return (
    <ol className="relative ml-2 space-y-3 border-l border-edge pl-5" aria-label="Linha temporal da invasão">
      {incident.stages.map((st) => (
        <li key={`${st.stage}-${st.atMs}`} className="relative">
          <span className="absolute -left-[27px] top-1 h-3 w-3 rounded-full border-2 border-accent bg-ink" aria-hidden="true" />
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-bold">{st.label}</span>
            <Badge tone="accent">{st.stage}</Badge>
            <span className="text-xs text-muted">{fmtMs(st.atMs)} ({fmtAgo(st.atMs)})</span>
            <span className="text-[11px] text-muted">passo {stageIndex(st.stage) + 1}/{STAGE_ORDER.length}</span>
          </div>
          <p className="mt-0.5 text-sm text-slate-300">{st.detail}</p>
          {st.ttps.length > 0 ? (
            <p className="mt-1 flex flex-wrap gap-1">
              {st.ttps.map((t) => (
                <span key={t} className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-accent">{t}</span>
              ))}
            </p>
          ) : null}
        </li>
      ))}
      <li className="text-[11px] text-muted">Estágio mais avançado detetado: passo {maxIdx + 1} de {STAGE_ORDER.length}.</li>
    </ol>
  )
}


export function TacticalScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [selectedId, setSelectedId] = useState<string>(SIM_INCIDENTS[0]?.id ?? '')
  const [audit, setAudit] = useState<AuditEntry[]>(sim ? SIM_AUDIT : [])
  const [auditError, setAuditError] = useState<string | null>(null)
  const [loadingAudit, setLoadingAudit] = useState(false)
  const [plan, setPlan] = useState<PolicyPlan | null>(sim ? SIM_POLICY_PLAN : null)
  const [evalTarget, setEvalTarget] = useState('WS-1042')
  const [evalScore, setEvalScore] = useState('0.93')
  const [evalCanary, setEvalCanary] = useState(true)
  const [evalSeverity, setEvalSeverity] = useState('2')
  const [evalError, setEvalError] = useState<string | null>(null)
  const [evaluating, setEvaluating] = useState(false)

  const selected = sim
    ? (SIM_INCIDENTS.find((i) => i.id === selectedId) ?? SIM_INCIDENTS[0])
    : null

  // --- Prompt 4: feed real (modo real apenas; simData nunca entra aqui) ---
  const [realIncidents, setRealIncidents] = useState<IncidentView[]>([])
  const [realTotal, setRealTotal] = useState(0)
  const [realLoading, setRealLoading] = useState(false)
  const [realError, setRealError] = useState<string | null>(null)
  const [realSelectedId, setRealSelectedId] = useState<string>('')
  const [filterSeverity, setFilterSeverity] = useState<string>('')
  const [filterStage, setFilterStage] = useState('')
  const [filterStatus, setFilterStatus] = useState<string>('')
  const [page, setPage] = useState(0)
  const PAGE_SIZE = 20
  const [patchStatus, setPatchStatus] = useState<string>('investigating')
  const [patchBusy, setPatchBusy] = useState(false)
  const [patchError, setPatchError] = useState<string | null>(null)
  const [streamLive, setStreamLive] = useState(false)

  const loadReal = useCallback(async () => {
    if (sim || !identity) return
    setRealLoading(true)
    setRealError(null)
    try {
      const filters: IncidentFilters = { limit: PAGE_SIZE, offset: page * PAGE_SIZE }
      if (filterSeverity !== '') filters.severity = Number(filterSeverity)
      if (filterStage.trim()) filters.stage = filterStage.trim()
      if (filterStatus) filters.status = filterStatus
      const r = await api.listIncidents(identity, filters)
      setRealIncidents(r.incidents)
      setRealTotal(r.total)
      if (r.incidents[0]) setRealSelectedId((prev) => prev || r.incidents[0]!.id)
    } catch (e) {
      setRealError(e instanceof Error ? e.message : 'Erro ao carregar incidentes')
    } finally {
      setRealLoading(false)
    }
  }, [identity, sim, page, filterSeverity, filterStage, filterStatus])

  useEffect(() => {
    void loadReal()
  }, [loadReal])

  // SSE: atualizações em tempo real sem polling (cookie de sessão).
  useEffect(() => {
    if (sim || !identity) return
    const es = api.streamIncidents(
      (inc) => {
        setStreamLive(true)
        setRealIncidents((prev) => {
          const rest = prev.filter((p) => p.id !== inc.id)
          return [inc, ...rest].slice(0, PAGE_SIZE)
        })
        setRealTotal((t) => Math.max(t, 1))
      },
      () => setStreamLive(false),
    )
    return () => es.close()
  }, [identity, sim])

  const realSelected = !sim
    ? (realIncidents.find((i) => i.id === realSelectedId) ?? realIncidents[0] ?? null)
    : null

  async function applyStatus() {
    if (sim || !identity || !realSelected) return
    setPatchBusy(true)
    setPatchError(null)
    try {
      const r = await api.patchIncidentStatus(identity, realSelected.id, patchStatus)
      setRealIncidents((prev) => prev.map((p) => (p.id === r.incident.id ? r.incident : p)))
    } catch (e) {
      setPatchError(e instanceof Error ? e.message : 'Erro ao atualizar estado')
    } finally {
      setPatchBusy(false)
    }
  }

  const loadAudit = useCallback(async () => {
    if (sim || !identity) return
    try {
      const r = await api.audit(identity)
      setAudit(r.entries)
      setLoadingAudit(false)
    } catch (e) {
      setAuditError(e instanceof Error ? e.message : 'Erro ao carregar auditoria')
      setLoadingAudit(false)
    }
  }, [identity, sim])

  async function reloadAudit() {
    setLoadingAudit(true)
    setAuditError(null)
    await loadAudit()
  }

  useEffect(() => {
    let cancelled = false
    void (async () => {
      if (!cancelled) await loadAudit()
    })()
    return () => {
      cancelled = true
    }
  }, [loadAudit])

  async function evaluate() {
    if (!identity) return
    setEvalError(null)
    const score = Number(evalScore)
    if (Number.isNaN(score) || score < 0 || score > 1) {
      setEvalError('ml_score tem de estar entre 0.0 e 1.0')
      return
    }
    if (sim) {
      setPlan({
        matched_rule_id: evalCanary && score > 0.85 ? 'canary-high-ml' : undefined,
        automation_level: 'dry_run',
        actions: evalCanary && score > 0.85
          ? ['capture_forensic_snapshot', 'activate_tarpit', 'isolate_endpoint']
          : [],
        ttl_seconds: 900,
        observe_only: false,
      })
      return
    }
    setEvaluating(true)
    try {
      const r = await api.evaluatePolicy(identity, {
        target: evalTarget.trim(),
        canary_touch: evalCanary,
        ml_score: score,
        severity: Number(evalSeverity) || 0,
      })
      setPlan(r)
    } catch (e) {
      setEvalError(e instanceof Error ? e.message : 'Erro na avaliação da política')
    } finally {
      setEvaluating(false)
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-xl font-black">3 · Consola Tática de Incidentes (XAI + Kill Chain)</h1>
        {sim ? <SimulationTag /> : null}
      </div>

      <Panel
        title="Incidentes correlacionados"
        subtitle={
          sim
            ? 'SIMULAÇÃO: incidentes sintéticos com kill-chain e rationale XAI.'
            : 'REAL: feed Kafka (telemetry.correlated/decisions) persistido no Control Plane, isolado por tenant.'
        }
        actions={sim ? <SimulationTag /> : (
          <span className="flex items-center gap-2">
            <Badge tone={streamLive ? 'ok' : 'neutral'}>{streamLive ? 'stream ao vivo' : 'stream'}</Badge>
            <Badge tone="accent">GET /api/v1/incidents</Badge>
          </span>
        )}
      >
        {sim && selected ? (
          <>
            <div className="mb-4 flex flex-wrap gap-2" role="tablist" aria-label="Incidentes">
              {SIM_INCIDENTS.map((inc) => (
                <button
                  key={inc.id}
                  type="button"
                  role="tab"
                  aria-selected={selected.id === inc.id}
                  onClick={() => setSelectedId(inc.id)}
                  className={`rounded-lg border px-3 py-1.5 text-left text-xs font-bold ${
                    selected.id === inc.id ? 'border-accent bg-accent/15 text-white' : 'border-edge bg-panel-2 text-slate-300'
                  }`}
                >
                  {inc.id} · {inc.title}
                </button>
              ))}
            </div>
            <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
              <div>
                <div className="mb-3 flex flex-wrap items-center gap-2">
                  <Badge tone={severityTone(selected.severity)}>{selected.severity}</Badge>
                  <Badge tone="neutral">{selected.attack_stage}</Badge>
                  <Badge tone={selected.approved ? 'ok' : 'warn'}>
                    {selected.approved ? 'decisão aprovada' : 'decisão recusada/monitorizada'}
                  </Badge>
                  {selected.matched_rule ? <Badge tone="accent">regra: {selected.matched_rule}</Badge> : null}
                  <span className="font-mono text-[11px] text-muted">origem {selected.source_ip}</span>
                </div>
                <KillChain incident={selected} />
              </div>
              <div className="space-y-3">
                <ScoreBar score={selected.ml_score} />
                <div>
                  <h3 className="text-xs font-bold uppercase tracking-wide text-muted">Explicação (XAI / rationale)</h3>
                  <p className="mt-1 rounded-lg border border-edge bg-panel-2/60 p-3 text-sm leading-relaxed text-slate-200">
                    {selected.rationale}
                  </p>
                </div>
                <div>
                  <h3 className="text-xs font-bold uppercase tracking-wide text-muted">TTPs / MITRE</h3>
                  <p className="mt-1 flex flex-wrap gap-1">
                    {selected.ttps.map((t) => (
                      <span key={t} className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-accent">{t}</span>
                    ))}
                  </p>
                </div>
              </div>
            </div>
          </>
        ) : realLoading ? (
          <Spinner label="A carregar incidentes reais…" />
        ) : realError ? (
          <Banner tone="danger">Falha ao carregar incidentes: {realError}</Banner>
        ) : realIncidents.length === 0 ? (
          <EmptyState
            title="Sem incidentes para este tenant"
            hint="O feed Kafka (telemetry.correlated/decisions) ainda não publicou incidentes para o seu tenant, ou os filtros excluem tudo. Ajusta os filtros ou verifica a ingestão no Control Plane."
          />
        ) : (
          <RealIncidentsPanel
            incidents={realIncidents}
            total={realTotal}
            selected={realSelected}
            onSelect={setRealSelectedId}
            streamLive={streamLive}
            onReload={() => void loadReal()}
            filters={{
              severity: filterSeverity, stage: filterStage, status: filterStatus,
              onSeverity: (v) => { setFilterSeverity(v); setPage(0) },
              onStage: (v) => { setFilterStage(v); setPage(0) },
              onStatus: (v) => { setFilterStatus(v); setPage(0) },
            }}
            page={page}
            pageSize={PAGE_SIZE}
            onPage={setPage}
            patchStatus={patchStatus}
            onPatchStatus={setPatchStatus}
            patchBusy={patchBusy}
            patchError={patchError}
            onApplyStatus={() => void applyStatus()}
          />
        )}
      </Panel>

      <div className="grid gap-4 lg:grid-cols-2">
        <Panel
          title="Avaliador de Política (Policy Engine)"
          subtitle="POST /api/v1/policy/evaluate — regra por omissão: canary_touch && ml_score>0.85, TTL 900s. Ativos protegidos removem ações sensíveis; observe nunca executa."
          actions={sim ? <SimulationTag /> : undefined}
        >
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Alvo" htmlFor="eval-target">
              <TextInput id="eval-target" value={evalTarget} onChange={(e) => setEvalTarget(e.target.value)} />
            </Field>
            <Field label="ML score (0.0–1.0)" htmlFor="eval-score">
              <TextInput id="eval-score" value={evalScore} onChange={(e) => setEvalScore(e.target.value)} inputMode="decimal" />
            </Field>
            <Field label="Severidade" htmlFor="eval-severity">
              <Select id="eval-severity" value={evalSeverity} onChange={(e) => setEvalSeverity(e.target.value)}>
                <option value="0">0 · INFO</option>
                <option value="1">1 · WARNING</option>
                <option value="2">2 · CRITICAL</option>
              </Select>
            </Field>
            <label className="flex items-end gap-2 pb-2 text-sm font-semibold">
              <input
                type="checkbox"
                checked={evalCanary}
                onChange={(e) => setEvalCanary(e.target.checked)}
                className="h-4 w-4 accent-sky-400"
              />
              canary_touch
            </label>
          </div>
          {evalError ? <div className="mt-3"><Banner tone="warn">{evalError}</Banner></div> : null}
          <div className="mt-3">
            <PrimaryButton type="button" onClick={() => void evaluate()} disabled={evaluating}>
              {evaluating ? 'A avaliar…' : 'Avaliar política'}
            </PrimaryButton>
          </div>
          {plan ? (
            <div className="mt-4 rounded-xl border border-edge bg-panel-2/60 p-3 text-sm">
              <p className="flex flex-wrap items-center gap-2">
                <Badge tone={plan.observe_only ? 'warn' : 'ok'}>
                  {plan.observe_only ? 'observe-only (nada executa)' : 'plano executável'}
                </Badge>
                <Badge tone="neutral">nível: {plan.automation_level}</Badge>
                {plan.matched_rule_id ? <Badge tone="accent">regra: {plan.matched_rule_id}</Badge> : null}
                {plan.ttl_seconds ? <Badge tone="neutral">TTL {plan.ttl_seconds}s</Badge> : null}
              </p>
              <p className="mt-2 text-slate-300">
                {plan.actions.length > 0 ? (
                  <>Ações do plano: {plan.actions.map((a) => (
                    <span key={a} className="mr-1 inline-block rounded bg-panel px-1.5 py-0.5 font-mono text-[11px] text-accent">{a}</span>
                  ))}</>
                ) : (
                  'Nenhuma ação (regra não correspondeu ou modo observe).'
                )}
              </p>
              {plan.blocked_protected_actions && plan.blocked_protected_actions.length > 0 ? (
                <p className="mt-2 text-danger">
                  Bloqueadas por ativo protegido: {plan.blocked_protected_actions.join(', ')}
                </p>
              ) : null}
            </div>
          ) : (
            <p className="mt-3 text-xs text-muted">Sem avaliação ainda. Ajusta os factos e avalia.</p>
          )}
        </Panel>

        <Panel
          title="Audit-decision log"
          subtitle="GET /api/v1/audit — ações tomadas ou recusadas, com hash encadeado (tamper-evidente)."
          actions={
            sim ? <SimulationTag /> : (
              <GhostButton type="button" onClick={() => void reloadAudit()} disabled={loadingAudit}>
                {loadingAudit ? 'A carregar…' : 'Recarregar'}
              </GhostButton>
            )
          }
        >
          {auditError ? <Banner tone="warn">{auditError}</Banner> : null}
          {loadingAudit ? <Spinner label="A carregar auditoria…" /> : null}
          {audit.length === 0 && !loadingAudit ? (
            <EmptyState
              title="Auditoria vazia"
              hint={
                sim
                  ? 'SIMULAÇÃO sem registos.'
                  : 'Sem entradas para este tenant. Ações no Control Plane (postura, opt-ins, aprovações, kill-switch…) aparecem aqui.'
              }
            />
          ) : (
            <ol className="max-h-96 space-y-2 overflow-y-auto pr-1">
              {[...audit].reverse().map((e) => (
                <li key={e.seq} className="rounded-lg border border-edge/70 bg-panel-2/50 px-3 py-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-muted">#{e.seq}</span>
                    <span className="font-bold text-slate-200">{e.action}</span>
                    <span className="text-muted">{fmtMs(e.timestamp_ms)}</span>
                    <span className="font-mono text-[11px] text-accent">{e.actor}</span>
                  </div>
                  <p className="mt-1 break-words text-slate-300">{e.detail}</p>
                  <p className="mt-1 break-all font-mono text-[10px] text-muted">hash {e.hash.slice(0, 16)}…</p>
                </li>
              ))}
            </ol>
          )}
        </Panel>
      </div>
    </div>
  )
}
