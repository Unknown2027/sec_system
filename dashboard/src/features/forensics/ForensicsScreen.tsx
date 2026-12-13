import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../../api/client'
import type { ChainVerifyResult, EvidenceBundle, ForensicCase } from '../../api/types'
import {
  Badge, Banner, EmptyState, Field, GhostButton, Panel, PrimaryButton,
  SimulationTag, Spinner, TextInput,
} from '../../components/ui'
import { fmtMs } from '../../lib/format'
import { buildAttribution, goldenTrio, ispAlertText } from '../../lib/domain'
import type { ExternalContext, InternalContext } from '../../lib/domain'
import { useSession } from '../../session/sessionContext'
import { SIM_CHAIN, SIM_FORENSIC_CASES } from '../../sim/simData'

function downloadText(filename: string, text: string) {
  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}

export function ForensicsScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [cases, setCases] = useState<ForensicCase[]>(sim ? SIM_FORENSIC_CASES : [])
  const [chain, setChain] = useState<ChainVerifyResult | null>(sim ? SIM_CHAIN : null)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [verifying, setVerifying] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [selectedRef, setSelectedRef] = useState<string>(SIM_FORENSIC_CASES[0]?.forensic_ref ?? '')
  const [internal, setInternal] = useState<InternalContext>({
    internal_ip: '', mac_address: '', host: '', user_account: '',
  })
  const [external, setExternal] = useState<ExternalContext>({
    src_ip: '', src_port: '', timestamp_utc_ms: '', asn: '', abuse_contact: '', opsec_hints: [],
  })
  const [opsecText, setOpsecText] = useState('')
  const [exportReason, setExportReason] = useState('')
  const [bundle, setBundle] = useState<EvidenceBundle | null>(null)
  const [ispCopied, setIspCopied] = useState(false)

  const selected = useMemo(
    () => cases.find((c) => c.forensic_ref === selectedRef) ?? cases[0],
    [cases, selectedRef],
  )

  const loadCases = useCallback(async () => {
    if (sim || !identity) return
    try {
      const r = await api.forensicCases(identity)
      setCases(r.cases)
      if (r.cases[0]) setSelectedRef(r.cases[0].forensic_ref)
      setLoading(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao listar casos forenses')
      setLoading(false)
    }
  }, [identity, sim])

  async function reloadCases() {
    setLoading(true)
    setError(null)
    await loadCases()
  }

  useEffect(() => {
    let cancelled = false
    void (async () => {
      if (!cancelled) await loadCases()
    })()
    return () => {
      cancelled = true
    }
  }, [loadCases])

  async function verify() {
    if (!identity) return
    setVerifying(true)
    setError(null)
    try {
      if (sim) {
        setChain(SIM_CHAIN)
        setNotice('SIMULAÇÃO: cadeia verificada localmente (7 registos).')
        return
      }
      const r = await api.verifyChain(identity)
      setChain(r)
      setNotice(r.valid ? `Cadeia ÍNTEGRA (${r.checked} registos).` : `Cadeia ADULTERADA: ${r.detail}`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Verificação recusada')
    } finally {
      setVerifying(false)
    }
  }

  async function exportBundle() {
    if (!identity) return
    if (!exportReason.trim()) {
      setError('Motivo da exportação obrigatório (registo de custódia).')
      return
    }
    setExporting(true)
    setError(null)
    try {
      if (sim) {
        setBundle({
          client_id: identity.clientId,
          cases,
          chain_of_custody: SIM_CHAIN,
          bundle_hash_sha256: 'sim-bundle-hash',
        })
        setNotice('SIMULAÇÃO: Evidence Bundle montado localmente (motivo registado).')
        return
      }
      const b = await api.exportBundle(identity, exportReason.trim())
      setBundle(b)
      setNotice(`Evidence Bundle exportado: ${b.bundle_hash_sha256.slice(0, 16)}… (${b.cases.length} casos).`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Exportação recusada')
    } finally {
      setExporting(false)
    }
  }

  function generateIspAlert() {
    if (!selected) return
    const text = ispAlertText(selected)
    downloadText(`alerta-isp-${selected.forensic_ref.replace(/[^a-zA-Z0-9_-]/g, '')}.txt`, text)
    setIspCopied(true)
    setNotice(`Alerta ISP gerado${sim ? ' (SIMULAÇÃO)' : ''}: ${goldenTrio(selected)}`)
  }

  function showBundleFile() {
    if (!bundle) return
    const payload = sim
      ? { simulation: true, bundle }
      : bundle
    downloadText('evidence-bundle.json', JSON.stringify(payload, null, 2))
  }

  const attribution = selected
    ? buildAttribution(selected, internal, {
        ...external,
        opsec_hints: opsecText.split(/[\n,]/).map((s) => s.trim()).filter(Boolean),
      })
    : null

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-lg font-black">5 · Perícia &amp; Atribuição</h1>
        {sim ? <SimulationTag /> : null}
        <Badge tone="accent">forensic_investigator ou admin+MFA</Badge>
      </div>
      {error ? <Banner tone="warn">/forensics: {error}</Banner> : null}
      {notice ? <Banner tone="ok">{notice}</Banner> : null}
      {loading ? <Spinner label="A carregar casos forenses…" /> : null}

      <div className="grid gap-3 lg:grid-cols-2">
        <Panel
          title="Cadeia de Custódia"
          subtitle="GET /api/v1/forensics/verify-chain — recomputação criptográfica sob demanda."
          actions={sim ? <SimulationTag /> : undefined}
        >
          <div className="flex flex-wrap items-center gap-2">
            {chain ? (
              <>
                <span
                  className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-black ${
                    chain.valid ? 'border-ok/60 bg-ok/15 text-ok' : 'border-danger/60 bg-danger/15 text-danger'
                  }`}
                  role="status"
                >
                  <svg viewBox="0 0 24 24" className="h-3.5 w-3.5" fill="none" stroke="currentColor" strokeWidth="2.5" aria-hidden="true">
                    <path d="M12 3l7 3v5c0 5-3.2 8.4-7 10-3.8-1.6-7-5-7-10V6l7-3z" />
                    {chain.valid ? <path d="M9 12l2 2 4-4" /> : <path d="M9 9l6 6M15 9l-6 6" />}
                  </svg>
                  {chain.valid ? 'Cadeia ÍNTEGRA' : 'Cadeia ADULTERADA'}
                </span>
                <span className="text-xs text-slate-300">{chain.checked} registo(s)</span>
                {chain.source ? <span className="text-[11px] text-muted">fonte: {chain.source}</span> : null}
                {chain.head_hash ? <span className="max-w-44 truncate font-mono text-[10px] text-muted" title={chain.head_hash}>head {chain.head_hash}</span> : null}
                {chain.tampered_seq != null ? <span className="text-xs font-bold text-danger">adulteração no seq {chain.tampered_seq}</span> : null}
                <span className="text-[11px] text-muted">{chain.detail}</span>
              </>
            ) : (
              <span className="text-xs text-muted">Ainda não verificado nesta sessão.</span>
            )}
            <div className="ml-auto flex flex-wrap gap-1.5">
              <PrimaryButton type="button" onClick={() => void verify()} disabled={verifying}>
                {verifying ? 'A verificar…' : 'Verificar cadeia de custódia'}
              </PrimaryButton>
              {!sim ? (
                <GhostButton type="button" onClick={() => void reloadCases()} disabled={loading}>
                  Recarregar casos
                </GhostButton>
              ) : null}
            </div>
          </div>
        </Panel>

        <Panel
          title="Dossier Judicial Assinado (Evidence Bundle)"
          subtitle="POST /api/v1/forensics/export — exige motivo (registo de custódia)."
          actions={sim ? <SimulationTag /> : undefined}
        >
          <div className="grid gap-2 sm:grid-cols-[1fr_auto] sm:items-end">
            <Field label="Motivo da exportação (obrigatório)" htmlFor="export-reason">
              <TextInput
                id="export-reason"
                value={exportReason}
                onChange={(e) => setExportReason(e.target.value)}
                placeholder="ex.: Processo judicial 123/2026 — Ministério Público"
              />
            </Field>
            <PrimaryButton type="button" onClick={() => void exportBundle()} disabled={exporting || !exportReason.trim()}>
              {exporting ? 'A exportar…' : 'Exportar Evidence Bundle'}
            </PrimaryButton>
          </div>
          {bundle ? (
            <div className="mt-2 flex flex-wrap items-center gap-2 rounded-xl border border-edge bg-panel-2/60 px-2.5 py-2 text-xs">
              <Badge tone="accent">bundle {bundle.bundle_hash_sha256.slice(0, 14)}…</Badge>
              <Badge tone={bundle.chain_of_custody.valid ? 'ok' : 'danger'}>
                {bundle.chain_of_custody.valid ? 'cadeia íntegra' : 'cadeia adulterada'}
              </Badge>
              {sim ? <SimulationTag /> : null}
              <span className="text-[11px] text-muted">{bundle.cases.length} caso(s)</span>
              <GhostButton type="button" onClick={showBundleFile} className="ml-auto">
                Descarregar bundle (JSON){sim ? ' — SIMULAÇÃO' : ''}
              </GhostButton>
            </div>
          ) : (
            <p className="mt-1.5 text-[11px] text-muted">Nenhum bundle exportado nesta sessão.</p>
          )}
        </Panel>
      </div>

      <Panel
        title="Casos forenses e Atribuição"
        subtitle="Contexto interno (LAN) e externo (Internet) com o Trio de Ouro anti-CGNAT."
        actions={sim ? <SimulationTag /> : undefined}
      >
        {cases.length === 0 ? (
          <EmptyState
            title="Sem casos forenses"
            hint={sim
              ? 'SIMULAÇÃO sem casos.'
              : 'Nenhum pedido forense para este tenant ainda (capture_forensic_snapshot do Core popula forensic_requests.jsonl).'}
          />
        ) : (
          <>
            <div className="mb-2.5 flex flex-wrap gap-1.5" role="tablist" aria-label="Casos forenses">
              {cases.map((c) => (
                <button
                  key={c.forensic_ref}
                  type="button"
                  role="tab"
                  aria-selected={selected?.forensic_ref === c.forensic_ref}
                  onClick={() => setSelectedRef(c.forensic_ref)}
                  className={`rounded-lg border px-2.5 py-1 text-left text-xs font-bold ${
                    selected?.forensic_ref === c.forensic_ref
                      ? 'border-accent bg-accent/15 text-white'
                      : 'border-edge bg-panel-2 text-slate-300'
                  }`}
                >
                  {c.forensic_ref} · {c.src_ip}:{c.src_port}
                </button>
              ))}
            </div>
            {selected && attribution ? (
              <div className="grid gap-3 lg:grid-cols-3">
                <div className="rounded-xl border border-edge bg-panel-2/60 p-3">
                  <h3 className="text-[11px] font-bold uppercase tracking-wide text-muted">Trio de Ouro anti-CGNAT</h3>
                  <p className="mt-1 font-mono text-xs font-bold text-accent">{goldenTrio(selected)}</p>
                  <dl className="mt-2 max-h-36 space-y-0.5 overflow-y-auto pr-1 text-[11px] text-slate-300">
                    <div className="flex justify-between gap-2"><dt className="text-muted">src_ip</dt><dd className="font-mono">{selected.src_ip}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-muted">src_port</dt><dd className="font-mono">{selected.src_port}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-muted">timestamp_utc_ms</dt><dd className="font-mono">{selected.timestamp_utc_ms}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-muted">data/hora local</dt><dd className="font-mono">{fmtMs(Number(selected.timestamp_utc_ms) || 0)}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-muted">decisão</dt><dd className="font-mono">{selected.decision_id}</dd></div>
                    {selected.incident_id ? <div className="flex justify-between gap-2"><dt className="text-muted">incidente</dt><dd className="font-mono">{selected.incident_id}</dd></div> : null}
                    {selected.provenance ? <div className="flex justify-between gap-2"><dt className="text-muted">proveniência</dt><dd className="font-mono">{selected.provenance}</dd></div> : null}
                    {selected.kind ? <div className="flex justify-between gap-2"><dt className="text-muted">tipo</dt><dd className="font-mono">{selected.kind}</dd></div> : null}
                    {selected.simulation ? <div className="flex justify-between gap-2"><dt className="text-muted">origem</dt><dd><Badge tone="warn">SIMULAÇÃO/dry_run</Badge></dd></div> : null}
                    <div><dt className="text-muted">evidence_hash_sha256</dt><dd className="break-all font-mono text-[10px]">{selected.evidence_hash_sha256}</dd></div>
                    {selected.evidence_hash_sha512 ? <div><dt className="text-muted">evidence_hash_sha512</dt><dd className="break-all font-mono text-[10px]">{selected.evidence_hash_sha512}</dd></div> : null}
                  </dl>
                  {selected.evidence_ids?.length ? (
                    <div className="mt-2">
                      <h4 className="text-[10px] font-bold uppercase tracking-wide text-muted">Evidências seladas (WORM/BYOK)</h4>
                      <ul className="mt-0.5 space-y-0.5 break-all font-mono text-[10px] text-slate-300">
                        {selected.evidence_ids.map((id) => <li key={id}>{id}</li>)}
                      </ul>
                    </div>
                  ) : null}
                  <div className="mt-2.5">
                    <PrimaryButton type="button" onClick={generateIspAlert} className="w-full">
                      Gerar Alerta Urgente ISP (preservação de logs)
                    </PrimaryButton>
                    {ispCopied ? <p className="mt-1 text-[11px] text-ok">Ficheiro de alerta descarregado.</p> : null}
                  </div>
                </div>
                <div className="rounded-xl border border-edge bg-panel-2/60 p-3">
                  <h3 className="text-[11px] font-bold uppercase tracking-wide text-muted">Contexto Interno (LAN)</h3>
                  <dl className="mt-1.5 space-y-0.5 text-[11px] text-slate-300">
                    <div className="flex justify-between gap-2"><dt className="text-muted">IP interno → MAC</dt><dd className="font-mono">{attribution.internal.internal_ip} → {attribution.internal.mac_address}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-muted">Host/Porta</dt><dd className="font-mono">{attribution.internal.host}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-muted">Conta</dt><dd className="font-mono">{attribution.internal.user_account}</dd></div>
                  </dl>
                  <div className="mt-2 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-1">
                    <Field label="MAC (DHCP/ARP)" htmlFor="ctx-mac">
                      <TextInput id="ctx-mac" value={internal.mac_address} onChange={(e) => setInternal((p) => ({ ...p, mac_address: e.target.value }))} placeholder="AA:BB:CC:DD:EE:FF" />
                    </Field>
                    <Field label="Host / porta" htmlFor="ctx-host">
                      <TextInput id="ctx-host" value={internal.host} onChange={(e) => setInternal((p) => ({ ...p, host: e.target.value }))} placeholder="WS-1042 / switchport 12" />
                    </Field>
                    <Field label="Conta de utilizador" htmlFor="ctx-user">
                      <TextInput id="ctx-user" value={internal.user_account} onChange={(e) => setInternal((p) => ({ ...p, user_account: e.target.value }))} placeholder="utilizador@org" />
                    </Field>
                  </div>
                </div>

                <div className="rounded-xl border border-edge bg-panel-2/60 p-3">
                  <h3 className="text-[11px] font-bold uppercase tracking-wide text-muted">Contexto Externo (Internet)</h3>
                  <dl className="mt-1.5 space-y-0.5 text-[11px] text-slate-300">
                    <div className="flex justify-between gap-2"><dt className="text-muted">ASN</dt><dd className="font-mono">{attribution.external.asn}</dd></div>
                    <div className="flex justify-between gap-2"><dt className="text-muted">abuse@ / CERT</dt><dd className="font-mono">{attribution.external.abuse_contact}</dd></div>
                    <div>
                      <dt className="text-muted">Pistas OPSEC</dt>
                      <dd className="mt-0.5">
                        {attribution.external.opsec_hints.length > 0 ? (
                          <ul className="list-disc pl-4">{attribution.external.opsec_hints.map((h) => <li key={h}>{h}</li>)}</ul>
                        ) : '—'}
                      </dd>
                    </div>
                  </dl>
                  <div className="mt-2 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-1">
                    <Field label="ASN" htmlFor="ctx-asn">
                      <TextInput id="ctx-asn" value={external.asn} onChange={(e) => setExternal((p) => ({ ...p, asn: e.target.value }))} placeholder="AS12345 Nome do ISP" />
                    </Field>
                    <Field label="Contacto abuse@" htmlFor="ctx-abuse">
                      <TextInput id="ctx-abuse" value={external.abuse_contact} onChange={(e) => setExternal((p) => ({ ...p, abuse_contact: e.target.value }))} placeholder="abuse@isp.example" />
                    </Field>
                    <Field label="Pistas OPSEC (separadas por vírgula)" htmlFor="ctx-opsec">
                      <TextInput id="ctx-opsec" value={opsecText} onChange={(e) => setOpsecText(e.target.value)} placeholder="User-Agent raro, domínio recém-registado" />
                    </Field>
                  </div>
                </div>
              </div>
            ) : null}
          </>
        )}
      </Panel>
    </div>
  )
}
