/**
 * Painel de incidentes REAIS (Prompt 4) — separado de TacticalScreen para
 * ser testável sem simulação e para manter simData fora do modo real.
 */
import type { Incident, IncidentStatus } from '../../api/types'
import {
  Badge, Banner, Field, GhostButton, PrimaryButton, Select, TextInput,
} from '../../components/ui'
import { severityTone, stageIndex, STAGE_ORDER } from '../../lib/domain'

const INCIDENT_STATUSES: IncidentStatus[] = [
  'open', 'investigating', 'contained', 'resolved', 'false_positive',
]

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

export interface RealIncidentFilters {
  severity: string
  stage: string
  status: string
  onSeverity: (v: string) => void
  onStage: (v: string) => void
  onStatus: (v: string) => void
}

export interface RealIncidentsPanelProps {
  incidents: Incident[]
  total: number
  selected: Incident | null
  onSelect: (id: string) => void
  streamLive: boolean
  onReload: () => void
  filters: RealIncidentFilters
  page: number
  pageSize: number
  onPage: (p: number) => void
  patchStatus: string
  onPatchStatus: (s: string) => void
  patchBusy: boolean
  patchError: string | null
  onApplyStatus: () => void
}

export function RealIncidentsPanel(props: RealIncidentsPanelProps) {
  const { incidents, total, selected, filters, page, pageSize } = props
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-2">
        <Field label="Severidade" htmlFor="f-severity">
          <Select id="f-severity" value={filters.severity} onChange={(e) => filters.onSeverity(e.target.value)}>
            <option value="">Todas</option>
            <option value="2">CRITICAL</option>
            <option value="1">WARNING</option>
            <option value="0">INFO</option>
          </Select>
        </Field>
        <Field label="Estágio" htmlFor="f-stage">
          <TextInput id="f-stage" value={filters.stage} onChange={(e) => filters.onStage(e.target.value)} placeholder="ex.: canary_hit" />
        </Field>
        <Field label="Estado" htmlFor="f-status">
          <Select id="f-status" value={filters.status} onChange={(e) => filters.onStatus(e.target.value)}>
            <option value="">Todos</option>
            {INCIDENT_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </Select>
        </Field>
        <GhostButton type="button" onClick={props.onReload}>
          Recarregar
        </GhostButton>
      </div>
      <p className="text-xs text-muted">
        {total} incidente(s) no total · stream {props.streamLive ? 'ao vivo' : 'a ligar…'}
      </p>
      <IncidentTabs incidents={incidents} selected={selected} onSelect={props.onSelect} />
      {selected ? <IncidentDetailPanel inc={selected} props={props} /> : null}
      <div className="flex items-center gap-2">
        <GhostButton type="button" onClick={() => props.onPage(Math.max(0, page - 1))} disabled={page === 0}>
          Anterior
        </GhostButton>
        <span className="text-xs text-muted">página {page + 1}</span>
        <GhostButton
          type="button"
          onClick={() => props.onPage(page + 1)}
          disabled={(page + 1) * pageSize >= total}
        >
          Seguinte
        </GhostButton>
      </div>
    </div>
  )
}

function IncidentDetailPanel({ inc, props }: { inc: Incident; props: RealIncidentsPanelProps }) {
  return (
    <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
      <div>
        <div className="mb-3 flex flex-wrap items-center gap-2">
          <Badge tone={severityTone(inc.severity_label)}>{inc.severity_label}</Badge>
          {inc.attack_stage ? <Badge tone="neutral">{inc.attack_stage}</Badge> : null}
          <Badge tone={inc.approved ? 'ok' : 'warn'}>
            {inc.approved ? 'decisão aprovada' : 'decisão recusada/monitorizada'}
          </Badge>
          {inc.matched_rule_id ? <Badge tone="accent">regra: {inc.matched_rule_id}</Badge> : null}
          <Badge tone="neutral">estado: {inc.status}</Badge>
          {inc.host ? <span className="font-mono text-[11px] text-muted">host {inc.host}</span> : null}
        </div>
        {inc.stages.length > 0 ? (
          <ol className="relative ml-2 space-y-3 border-l border-edge pl-5" aria-label="Estágios da kill-chain">
            {inc.stages.map((st) => (
              <li key={st} className="relative">
                <span className="absolute -left-[27px] top-1 h-3 w-3 rounded-full border-2 border-accent bg-ink" aria-hidden="true" />
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-bold">{st}</span>
                  <Badge tone="accent">{st}</Badge>
                  <span className="text-[11px] text-muted">passo {stageIndex(st) + 1}/{STAGE_ORDER.length}</span>
                </div>
              </li>
            ))}
            <li className="text-[11px] text-muted">{inc.event_ids.length} evento(s) correlacionado(s).</li>
          </ol>
        ) : (
          <p className="text-sm text-muted">Sem estágios de kill-chain registados — ver eventos correlacionados.</p>
        )}
        {inc.decision_id ? (
          <p className="mt-2 font-mono text-[11px] text-muted">
            decisão {inc.decision_id} · {inc.decision_ids.length} decisão(ões)
          </p>
        ) : null}
      </div>
      <div className="space-y-3">
        <ScoreBar score={inc.ml_score} />
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wide text-muted">Explicação (XAI / rationale)</h3>
          <p className="mt-1 rounded-lg border border-edge bg-panel-2/60 p-3 text-sm leading-relaxed text-slate-200">
            {inc.rationale || 'Sem rationale registado.'}
          </p>
          <div className="mt-2">
            <GhostButton
              type="button"
              onClick={() => {
                if (typeof window === 'undefined' || !('speechSynthesis' in window)) return
                window.speechSynthesis.cancel()
                const text = `Resumo XAI. ${inc.title}. Severidade ${inc.severity_label}. ${inc.rationale || 'Sem rationale registado.'}`.slice(0, 400)
                const u = new SpeechSynthesisUtterance(text)
                u.lang = 'pt-PT'
                window.speechSynthesis.speak(u)
              }}
            >
              🔊 Ler resumo XAI
            </GhostButton>
          </div>
        </div>
        {(inc.ti_reputation || (inc.ti_score ?? 0) > 0) ? (
          <div>
            <h3 className="text-xs font-bold uppercase tracking-wide text-muted">Threat Intelligence</h3>
            <p className="mt-1 flex flex-wrap gap-1">
              {inc.ti_reputation ? <Badge tone={inc.ti_reputation === 'malicious' ? 'danger' : 'warn'}>TI: {inc.ti_reputation}</Badge> : null}
              {(inc.ti_score ?? 0) > 0 ? <span className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-accent">score {inc.ti_score!.toFixed(2)}</span> : null}
              {(inc.ti_tags ?? []).map((t, i) => (
                <span key={`${i}:${t}`} className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-accent">{t}</span>
              ))}
            </p>
            {(inc.ti_indicators ?? []).length > 0 ? (
              <p className="mt-1 font-mono text-[11px] text-muted">indicadores: {(inc.ti_indicators ?? []).join(', ')}</p>
            ) : null}
          </div>
        ) : null}
        {inc.ttps.length > 0 ? (
          <div>
            <h3 className="text-xs font-bold uppercase tracking-wide text-muted">TTPs / MITRE</h3>
            <p className="mt-1 flex flex-wrap gap-1">
              {inc.ttps.map((t) => (
                <span key={t} className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-accent">{t}</span>
              ))}
            </p>
          </div>
        ) : null}
        <div>
          <h3 className="text-xs font-bold uppercase tracking-wide text-muted">Triagem SOC</h3>
          <div className="mt-2 flex flex-wrap items-end gap-2">
            <Field label="Novo estado" htmlFor="patch-status">
              <Select id="patch-status" value={props.patchStatus} onChange={(e) => props.onPatchStatus(e.target.value)}>
                {INCIDENT_STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </Select>
            </Field>
            <PrimaryButton type="button" onClick={props.onApplyStatus} disabled={props.patchBusy}>
              {props.patchBusy ? 'A guardar…' : 'Atualizar estado'}
            </PrimaryButton>
          </div>
          {props.patchError ? <div className="mt-2"><Banner tone="warn">{props.patchError}</Banner></div> : null}
          <p className="mt-1 text-[11px] text-muted">Registado no audit_log como incident_status_update.</p>
        </div>
      </div>
    </div>
  )
}

function IncidentTabs(p: { incidents: Incident[]; selected: Incident | null; onSelect: (id: string) => void }) {
  return (
    <div className="mb-2 flex flex-wrap gap-2" role="tablist" aria-label="Incidentes reais">
      {p.incidents.map((inc) => (
        <button
          key={inc.id}
          type="button"
          role="tab"
          aria-selected={p.selected?.id === inc.id}
          onClick={() => p.onSelect(inc.id)}
          className={`rounded-lg border px-3 py-1.5 text-left text-xs font-bold ${
            p.selected?.id === inc.id ? 'border-accent bg-accent/15 text-white' : 'border-edge bg-panel-2 text-slate-300'
          }`}
        >
          {inc.id} · {inc.title}
        </button>
      ))}
    </div>
  )
}
