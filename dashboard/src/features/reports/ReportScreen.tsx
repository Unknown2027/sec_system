import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import type { ExecutiveReport } from '../../api/types'
import {
  Banner, Badge, EmptyState, GhostButton, Panel, PrimaryButton,
  SimulationTag, Spinner,
} from '../../components/ui'
import { useSession } from '../../session/sessionContext'

function fmtMttr(ms: number): string {
  if (!ms) return '—'
  const h = Math.floor(ms / 3_600_000)
  const m = Math.floor((ms % 3_600_000) / 60_000)
  return `${h}h ${String(m).padStart(2, '0')}m`
}

/** Prompt 12 req. 4: Relatório Executivo & Compliance (HTML + PDF via print). */
export function ReportScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [report, setReport] = useState<ExecutiveReport | null>(null)
  const [loading, setLoading] = useState(!sim)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (sim || !identity) return
    try {
      setReport(await api.executiveReport(identity))
      setLoading(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao gerar relatório')
      setLoading(false)
    }
  }, [identity, sim])

  useEffect(() => {
    let cancelled = false
    void (async () => { if (!cancelled) await load() })()
    return () => { cancelled = true }
  }, [load])

  async function downloadHtml() {
    if (!identity) return
    try {
      if (sim) {
        setNotice('SIMULAÇÃO: download não executado (sem backend).')
        return
      }
      const html = await api.downloadReportHtml(identity)
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `fcf-relatorio-${identity.clientId}.html`
      a.click()
      URL.revokeObjectURL(url)
      setNotice('Relatório HTML descarregado. Abre-o e imprime para PDF (Ctrl/Cmd+P).')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao descarregar HTML')
    }
  }

  function printPdf() {
    if (sim) {
      setNotice('SIMULAÇÃO: impressão não executada.')
      return
    }
    window.print()
  }

  if (sim) {
    return (
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-xl font-black">Relatório Executivo &amp; Compliance</h1>
          <SimulationTag />
        </div>
        <Banner tone="info">Em SIMULAÇÃO o relatório não consulta o Control Plane. Muda para REAL para gerar dados do tenant.</Banner>
      </div>
    )
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-xl font-black">Relatório Executivo &amp; Compliance</h1>
        <Badge tone="accent">client_id = {identity?.clientId}</Badge>
        {!sim ? <GhostButton type="button" onClick={printPdf}>Imprimir / PDF</GhostButton> : null}
        {!sim ? <PrimaryButton type="button" onClick={() => void downloadHtml()}>Descarregar HTML</PrimaryButton> : null}
      </div>
      {error ? <Banner tone="warn">Control Plane: {error}</Banner> : null}
      {notice ? <Banner tone="ok">{notice}</Banner> : null}
      {loading ? <Spinner label="A agregar incidentes, agentes, consentimentos e cadeia de custódia…" /> : null}

      {!loading && !report ? (
        <EmptyState title="Sem relatório" hint="Recarrega ou verifica a ligação ao Control Plane." />
      ) : null}

      {report ? (
        <>
          <Panel title="Resumo executivo" subtitle={`Gerado a ${new Date(report.generated_at_ms).toLocaleString('pt-PT')} · edição ${report.edition}`}>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <div className="rounded-xl border border-edge bg-panel-2/50 p-3">
                <p className="text-[11px] uppercase text-muted">Incidentes bloqueados (contidos+resolvidos)</p>
                <p className="mt-1 text-2xl font-black">{report.incidents.contained + report.incidents.resolved}</p>
                <p className="text-xs text-muted">de {report.incidents.total} detetados · {report.incidents.open} abertos</p>
              </div>
              <div className="rounded-xl border border-edge bg-panel-2/50 p-3">
                <p className="text-[11px] uppercase text-muted">MTTR</p>
                <p className="mt-1 text-2xl font-black">{fmtMttr(report.incidents.mttr_ms)}</p>
                <p className="text-xs text-muted">contidos/resolvidos (criação→triagem)</p>
              </div>
              <div className="rounded-xl border border-edge bg-panel-2/50 p-3">
                <p className="text-[11px] uppercase text-muted">Cobertura de agentes</p>
                <p className="mt-1 text-2xl font-black">{report.agents.active}<span className="text-sm text-muted"> / {report.agents.quota || '—'}</span></p>
                <p className="text-xs text-muted">ativos (fonte: {report.agents.source})</p>
              </div>
              <div className="rounded-xl border border-edge bg-panel-2/50 p-3">
                <p className="text-[11px] uppercase text-muted">Cadeia de custódia</p>
                <p className="mt-1 text-2xl font-black">{report.custody_chain.valid ? 'Íntegra ✓' : 'Verificar'}</p>
                <p className="text-xs text-muted">{report.custody_chain.checked} registos · {report.custody_chain.cases} casos selados</p>
              </div>
            </div>
            <div className="mt-2.5 flex flex-wrap gap-2">
              <Badge tone="neutral">plano: {report.plan ? String(report.plan.plan_code) : 'não licenciado'}</Badge>
              <Badge tone="neutral">postura: {report.posture || 'observe'}</Badge>
              <Badge tone="neutral">ativos protegidos: {report.protected_assets}</Badge>
              <Badge tone={report.consents.all_off ? 'ok' : 'warn'}>
                consentimentos: {report.consents.all_off ? 'todos desligados (INV-1)' : 'módulos opt-in ativos'}
              </Badge>
            </div>
          </Panel>

          <div className="grid gap-3 md:grid-cols-2">
            <Panel title="Consentimentos LGPD/GDPR (INV-1/INV-5)" subtitle="Monitorização de utilizadores só com registo de consentimento válido.">
              <ul className="space-y-1 text-sm">
                {Object.entries(report.consents.modules).map(([mod, o]) => (
                  <li key={mod} className="flex flex-wrap items-center gap-2">
                    <span className="font-mono">{mod}</span>
                    {o.enabled
                      ? <Badge tone="warn">ATIVO — consentimento: {o.consent_record_ref ?? '—'}</Badge>
                      : <Badge tone="ok">desligado</Badge>}
                  </li>
                ))}
              </ul>
            </Panel>

            <Panel title="SLA / MTTR e severidade" subtitle="Agregado do período consultado (tenant).">
              <div className="flex flex-wrap gap-2 text-sm">
                <span>MTTR: <strong>{fmtMttr(report.incidents.mttr_ms)}</strong></span>
                {Object.entries(report.incidents.by_severity).map(([sev, n]) => (
                  <Badge key={sev} tone={sev === 'CRITICAL' ? 'danger' : sev === 'WARNING' ? 'warn' : 'neutral'}>
                    {sev}: {n}
                  </Badge>
                ))}
                {Object.entries(report.incidents.by_status).map(([st, n]) => (
                  <Badge key={st} tone="neutral">{st}: {n}</Badge>
                ))}
              </div>
            </Panel>
          </div>
        </>
      ) : null}
    </div>
  )
}

