import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../../api/client'
import type { Approval, LegalTokenIssued, PendingAction } from '../../api/types'
import {
  Badge, Banner, DangerButton, EmptyState, Field, GhostButton, Panel, PrimaryButton,
  Select, SimulationTag, Spinner, TextInput,
} from '../../components/ui'
import { fmtMs } from '../../lib/format'
import {
  CONTAINMENT_ACTIONS, COUNTER_TECHNIQUES, fourEyesReady, isCounterOffensive, parseList, tokenExpired,
} from '../../lib/domain'
import { useSession } from '../../session/sessionContext'
import { SIM_LEDGER } from '../../sim/simData'
import { useVoiceUi } from '../voice-ui/voiceUiStore'
import { DraftBanner } from '../voice-ui/DraftBanner'

export function CounterScreen(props: { voiceDraft?: Record<string, unknown> | null } = {}) {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  // Aprovação dupla (4 olhos) em duas etapas: pending -> confirm por 2.ª identidade.
  const [actionType, setActionType] = useState<string>('fingerprint_attacker_infra')
  const [target, setTarget] = useState('203.0.113.44')
  const [caseId, setCaseId] = useState('CASE-2026-07')
  const [approval, setApproval] = useState<Approval | null>(null)
  const [pendingQueue, setPendingQueue] = useState<Approval[]>([])
  const [loadingQueue, setLoadingQueue] = useState(false)

  // Token legal
  const [jurisdiction, setJurisdiction] = useState('RGPD')
  const [techniquesText, setTechniquesText] = useState('fingerprint_attacker_infra')
  const [scopeText, setScopeText] = useState('203.0.113.0/24')
  const [ttlSeconds, setTtlSeconds] = useState('3600')
  const [issued, setIssued] = useState<LegalTokenIssued | null>(null)
  const [pastToken, setPastToken] = useState('')

  // Ledger + kill-switch
  const [ledger, setLedger] = useState<PendingAction[]>(sim ? SIM_LEDGER : [])
  const [loadingLedger, setLoadingLedger] = useState(false)
  const [ksReason, setKsReason] = useState('Rollback imediato via consola SOC')
  const [confirmKill, setConfirmKill] = useState(false)
  const [nowMs, setNowMs] = useState(() => Date.now())

  useEffect(() => {
    const t = window.setInterval(() => setNowMs(Date.now()), 30_000)
    return () => window.clearInterval(t)
  }, [])

  const loadLedger = useCallback(async () => {
    if (sim || !identity) return
    try {
      const r = await api.pendingActions(identity)
      setLedger(r.actions)
      setError(null)
      setLoadingLedger(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao carregar ledger')
      setLoadingLedger(false)
    }
  }, [identity, sim])

  async function reloadLedger() {
    setLoadingLedger(true)
    await loadLedger()
  }

  useEffect(() => {
    let cancelled = false
    void (async () => {
      if (!cancelled) await loadLedger()
    })()
    return () => {
      cancelled = true
    }
  }, [loadLedger])

  // Prompt 13: draft vindo de comando de voz — pré-preenche o formulário
  // e exige revisão manual (a voz NUNCA despacha nem emite tokens).
  const [voiceDraftApplied, setVoiceDraftApplied] = useState(false)
  useEffect(() => {
    const d = props.voiceDraft
    if (!d || voiceDraftApplied) return
    let cancelled = false
    queueMicrotask(() => {
      if (cancelled) return
      const kind = typeof d.kind === 'string' ? d.kind : ''
      const tgt = typeof d.target === 'string' ? d.target : ''
      if (kind) setActionType(kind)
      if (tgt) setTarget(tgt)
      setVoiceDraftApplied(true)
      setNotice('Rascunho preenchido por voz — revise e confirme manualmente (nada foi executado).')
    })
    return () => {
      cancelled = true
    }
  }, [props.voiceDraft, voiceDraftApplied])

  const needsLegal = isCounterOffensive(actionType)
  const techniques = useMemo(() => parseList(techniquesText).filter(isCounterOffensive), [techniquesText])
  const scope = useMemo(() => parseList(scopeText), [scopeText])

  const loadQueue = useCallback(async () => {
    if (sim || !identity) return
    try {
      const r = await api.pendingApprovals(identity)
      setPendingQueue(r.approvals)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao carregar fila de aprovações')
    }
  }, [identity, sim])

  useEffect(() => {
    let cancelled = false
    void (async () => {
      if (!cancelled && !sim && identity) {
        setLoadingQueue(true)
        try {
          const r = await api.pendingApprovals(identity)
          if (!cancelled) setPendingQueue(r.approvals)
        } catch (e) {
          if (!cancelled) setError(e instanceof Error ? e.message : 'Erro ao carregar fila de aprovações')
        } finally {
          if (!cancelled) setLoadingQueue(false)
        }
      }
    })()
    return () => {
      cancelled = true
    }
  }, [identity, sim])

  async function createApproval() {
    if (!identity) return
    setBusy('approval')
    setError(null)
    setNotice(null)
    try {
      if (sim) {
        // Simulação: duas "identidades" locais distintas para demonstrar o fluxo.
        const pending: Approval = {
          id: 'appr-sim-1',
          client_id: identity.clientId,
          action_type: actionType,
          target: target.trim(),
          case_id: caseId.trim() || undefined,
          status: 'pending',
          requester_subject: identity.subject,
          approvers: [identity.subject],
          approver_roles: [identity.role],
          created_at_ms: Date.now(),
        }
        setApproval(pending)
        setPendingQueue((prev) => [pending, ...prev])
        setNotice('SIMULAÇÃO: pedido pending criado. Usa “Confirmar como 2.º aprovador” na fila para simular a 2.ª identidade.')
        return
      }
      // Etapa 1: apenas pending (o servidor liga ao requester autenticado).
      const ap = await api.createApproval(identity, {
        action_type: actionType,
        target: target.trim(),
        case_id: caseId.trim() || undefined,
      })
      setApproval(ap)
      setNotice(`Pedido ${ap.id} criado (pending). Aguarda confirmação por um 2.º utilizador distinto com MFA.`)
      await loadQueue()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Aprovação recusada')
    } finally {
      setBusy(null)
    }
  }

  async function confirmApproval(ap: Approval) {
    if (!identity) return
    setBusy(`confirm:${ap.id}`)
    setError(null)
    setNotice(null)
    try {
      if (sim) {
        const confirmer = identity.subject === ap.requester_subject ? 'sim-second-approver' : identity.subject
        const confirmed: Approval = {
          ...ap,
          status: 'approved',
          confirmer_subject: confirmer,
          confirmer_role: 'legal_approver',
          approvers: [ap.requester_subject, confirmer],
          approver_roles: [identity.role, 'legal_approver'],
        }
        setApproval(confirmed)
        setPendingQueue((prev) => prev.filter((p) => p.id !== ap.id))
        setNotice(`SIMULAÇÃO: ${ap.id} confirmado por ${confirmer} (4 olhos completo).`)
        return
      }
      const confirmed = await api.confirmApproval(identity, ap.id)
      setApproval(confirmed)
      setNotice(`Aprovação ${confirmed.id} confirmada por ${identity.subject} (4 olhos completo).`)
      await loadQueue()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Confirmação recusada')
    } finally {
      setBusy(null)
    }
  }

  async function issueToken() {
    if (!identity) return
    setBusy('token')
    setError(null)
    setNotice(null)
    try {
      if (sim) {
        const nowMs = Date.now()
        setIssued({
          token: 'simulado.assinatura-ed25519',
          claims: {
            token_id: 'ltok-sim-1',
            case_id: caseId.trim(),
            client_id: identity.clientId,
            jurisdiction,
            techniques,
            scope_allowlist: scope,
            not_before_ms: nowMs,
            expires_at_ms: nowMs + (Number(ttlSeconds) || 3600) * 1000,
            issued_by: identity.subject,
            approval_id: approval?.id,
          },
        })
        setNotice('SIMULAÇÃO: token legal emitido localmente (não assinado a sério).')
        return
      }
      const r = await api.issueLegalToken(identity, {
        case_id: caseId.trim(),
        jurisdiction,
        techniques,
        scope_allowlist: scope,
        approval_id: approval?.id,
        ttl_seconds: Number(ttlSeconds) || 3600,
      })
      setIssued(r)
      setNotice(`Token legal ${r.claims.token_id} emitido para ${r.claims.case_id}.`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Emissão do token recusada')
    } finally {
      setBusy(null)
    }
  }

  async function dispatch() {
    if (!identity) return
    setBusy('dispatch')
    setError(null)
    setNotice(null)
    try {
      if (sim) {
        setNotice(`SIMULAÇÃO: ação ${actionType} -> ${target.trim()} registada no ledger local.`)
        setLedger((prev) => [
          ...prev,
          {
            action_id: `act-sim-${Date.now()}`,
            client_id: identity.clientId,
            decision_id: 'dec-sim-ui',
            case_id: needsLegal ? caseId.trim() : undefined,
            action_type: actionType,
            target: target.trim(),
            expires_at_ms: Date.now() + 900_000,
            rolled_back: false,
          },
        ])
        return
      }
      const r = await api.dispatchAction(identity, {
        decision_id: 'dashboard-ui',
        action_type: actionType,
        target: target.trim(),
        case_id: needsLegal ? caseId.trim() : undefined,
        legal_token: needsLegal ? (issued?.token ?? pastToken.trim()) : undefined,
        approval_id: approval?.id,
        ttl_seconds: 900,
        capture_forensic: true,
      })
      setNotice(`Despacho registado: status=${r.status}${r.action_id ? ` action_id=${r.action_id}` : ''}${r.case_id ? ` caso=${r.case_id}` : ''}`)
      await loadLedger()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Despacho recusado')
    } finally {
      setBusy(null)
    }
  }

  async function killSwitch(payload: {
    token_id?: string; case_id?: string; action_id?: string; reason?: string
  }) {
    if (!identity) return
    setBusy('kill')
    setError(null)
    setNotice(null)
    try {
      if (sim) {
        setLedger((prev) =>
          prev.map((a) =>
            payload.case_id && a.case_id !== payload.case_id ? a
            : payload.action_id && a.action_id !== payload.action_id ? a
            : { ...a, rolled_back: true },
          ),
        )
        setConfirmKill(false)
        setNotice('SIMULAÇÃO: kill-switch aplicado localmente — ações marcadas como revertidas.')
        return
      }
      const r = await api.killSwitch(identity, { ...payload, reason: ksReason })
      setConfirmKill(false)
      setNotice(
        `Kill-switch: status=${r.status} tokens_revogados=${r.tokens_revoked ?? 0} rolled_back=${r.rolled_back ?? 0}` +
        (r.core_error ? ` (Core indisponível: ${r.core_error})` : ''),
      )
      await loadLedger()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Kill-switch recusado')
    } finally {
      setBusy(null)
    }
  }

  const activeLedger = ledger.filter((a) => !a.rolled_back)
  const claims = issued?.claims ?? null
  const claimsExpired = tokenExpired(claims)

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-lg font-black">4 · Centro de Controlo de Contra-Ofensiva e Ledger</h1>
        {sim ? <SimulationTag /> : null}
      </div>
      {error ? <Banner tone="warn">Control Plane: {error}</Banner> : null}
      {notice ? <Banner tone="ok">{notice}</Banner> : null}
      {voiceDraftApplied ? (
        <Banner tone="warn">
          Rascunho preenchido por voz — revise e confirme manualmente. Nenhuma ação foi executada por voz.
        </Banner>
      ) : null}
      <VoiceDraftBannerSlot />

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-12">
        <Panel
          title="Fluxo human-in-the-loop — aprovação dupla (4 olhos)"
          subtitle="Etapa 1: pedido pending. Etapa 2: 2.º utilizador com MFA confirma."
          actions={sim ? <SimulationTag /> : undefined}
          className="xl:col-span-4"
        >
          <div className="grid gap-2 sm:grid-cols-3">
            <Field label="Tipo de ação" htmlFor="ctr-action">
              <Select id="ctr-action" value={actionType} onChange={(e) => setActionType(e.target.value)}>
                <optgroup label="Contra-ofensiva (Gate Jurídico)">
                  {COUNTER_TECHNIQUES.map((a) => <option key={a} value={a}>{a}</option>)}
                </optgroup>
                <optgroup label="Contenção interna">
                  {CONTAINMENT_ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}
                </optgroup>
              </Select>
            </Field>
            <Field label="Alvo" htmlFor="ctr-target">
              <TextInput id="ctr-target" value={target} onChange={(e) => setTarget(e.target.value)} />
            </Field>
            <Field label="Caso legal (case_id)" htmlFor="ctr-case">
              <TextInput id="ctr-case" value={caseId} onChange={(e) => setCaseId(e.target.value)} />
            </Field>
          </div>
          <div className="mt-2.5 flex flex-wrap items-center gap-2">
            <PrimaryButton type="button" onClick={() => void createApproval()} disabled={busy === 'approval'}>
              {busy === 'approval' ? 'A registar…' : '1) Criar pedido (pending)'}
            </PrimaryButton>
            <span className="text-[11px] text-muted">
              Requester: <span className="font-mono">{identity?.subject}</span> ({identity?.role})
              {identity?.mfa ? ' · MFA' : ' · sem MFA'}
            </span>
          </div>
          {approval ? (
            <div className="mt-2.5 rounded-xl border border-edge bg-panel-2/60 p-2.5 text-xs">
              <p className="flex flex-wrap items-center gap-1.5">
                <Badge tone={fourEyesReady(approval) ? 'ok' : approval.status === 'pending' ? 'warn' : 'danger'}>
                  {fourEyesReady(approval) ? '4 OLHOS ✓' : approval.status === 'pending' ? 'PENDING — aguarda 2.º aprovador' : '4 OLHOS INCOMPLETO'}
                </Badge>
                <span className="font-mono text-[11px] text-muted">{approval.id}</span>
                <span className="text-[11px] text-muted">{fmtMs(approval.created_at_ms)}</span>
              </p>
              <p className="mt-1.5 text-[11px] text-slate-300">
                Requester: {approval.requester_subject}
                {approval.confirmer_subject ? ` · Confirmado por: ${approval.confirmer_subject} (${approval.confirmer_role ?? ''})` : ' · sem confirmação'}
              </p>
            </div>
          ) : (
            <p className="mt-2 text-[11px] text-muted">
              Sem aprovação registada nesta sessão. Contra-ofensiva sem 4 olhos confirmado é recusada pela API.
            </p>
          )}

          {/* Fila do 2.º aprovador */}
          <div className="mt-2.5 border-t border-edge pt-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-xs font-bold">Fila de aprovações pendentes (2.º aprovador)</h3>
              {!sim ? (
                <GhostButton type="button" onClick={() => void loadQueue()} disabled={loadingQueue}>
                  {loadingQueue ? 'A atualizar…' : 'Atualizar fila'}
                </GhostButton>
              ) : null}
            </div>
            {loadingQueue ? <Spinner label="A carregar fila…" /> : null}
            {!loadingQueue && pendingQueue.length === 0 ? (
              <p className="mt-1.5 text-[11px] text-muted">Sem pedidos pendentes neste tenant.</p>
            ) : (
              <div className="mt-2 max-h-28 space-y-1.5 overflow-y-auto pr-1">
                {pendingQueue.map((ap) => {
                  const isMine = identity ? ap.requester_subject === identity.subject : false
                  return (
                    <div key={ap.id} className="flex flex-wrap items-center gap-1.5 rounded-xl border border-edge bg-panel-2/60 p-2 text-xs">
                      <Badge tone="warn">PENDING</Badge>
                      <span className="font-mono text-[11px]">{ap.id}</span>
                      <span className="text-[11px] text-slate-300">{ap.action_type} → {ap.target}{ap.case_id ? ` · ${ap.case_id}` : ''}</span>
                      <span className="ml-auto flex items-center gap-1.5">
                        {isMine && !sim ? (
                          <span className="text-[10px] text-warn">requester</span>
                        ) : null}
                        <PrimaryButton
                          type="button"
                          disabled={busy === `confirm:${ap.id}` || (!sim && isMine)}
                          onClick={() => void confirmApproval(ap)}
                          title={isMine && !sim ? 'Auto-aprovação recusada pelo servidor (403)' : 'Confirmar como 2.º aprovador'}
                        >
                          {busy === `confirm:${ap.id}` ? 'A confirmar…' : sim ? 'Confirmar (sim)' : 'Confirmar (2.º)'}
                        </PrimaryButton>
                      </span>
                    </div>
                  )
                })}
              </div>
            )}
          </div>
        </Panel>

        <Panel
          title="Token de autorização legal (Ed25519) + scope_allowlist"
          subtitle="POST /api/v1/legal/tokens — caso, janela temporal, jurisdição e allowlist."
          actions={sim ? <SimulationTag /> : undefined}
          className="xl:col-span-4"
        >
          <div className="grid gap-2 grid-cols-2">
            <Field label="Jurisdição" htmlFor="lt-jurisdiction">
              <Select id="lt-jurisdiction" value={jurisdiction} onChange={(e) => setJurisdiction(e.target.value)}>
                <option value="RGPD">RGPD</option>
                <option value="LGPD">LGPD</option>
                <option value="NIS2">NIS2</option>
                <option value="CCPA">CCPA/CPRA</option>
                <option value="outro">Outro</option>
              </Select>
            </Field>
            <Field label="TTL (segundos)" htmlFor="lt-ttl">
              <TextInput id="lt-ttl" value={ttlSeconds} onChange={(e) => setTtlSeconds(e.target.value)} inputMode="numeric" />
            </Field>
            <Field label="Técnicas permitidas" htmlFor="lt-techniques">
              <TextInput id="lt-techniques" value={techniquesText} onChange={(e) => setTechniquesText(e.target.value)} />
            </Field>
            <Field label="scope_allowlist (IPs/CIDRs)" htmlFor="lt-scope">
              <TextInput id="lt-scope" value={scopeText} onChange={(e) => setScopeText(e.target.value)} />
            </Field>
          </div>
          <p className="mt-1.5 text-[11px] text-muted">
            Técnicas: {techniques.length > 0 ? techniques.join(', ') : '—'} · âmbito:{' '}
            {scope.length > 0 ? scope.join(', ') : '— (obrigatório)'}
          </p>
          <div className="mt-2.5 flex flex-wrap gap-1.5">
            <PrimaryButton type="button" onClick={() => void issueToken()} disabled={busy === 'token'}>
              {busy === 'token' ? 'A emitir…' : 'Emitir token legal'}
            </PrimaryButton>
            <PrimaryButton type="button" onClick={() => void dispatch()} disabled={busy === 'dispatch'}>
              {busy === 'dispatch' ? 'A despachar…' : `Despachar ação (${actionType})`}
            </PrimaryButton>
          </div>
          {needsLegal ? (
            <div className="mt-2.5">
              <Field label="…ou colar token legal já emitido (upload/emissão externa)" htmlFor="lt-paste">
                <TextInput id="lt-paste" value={pastToken} onChange={(e) => setPastToken(e.target.value)} placeholder="base64url(payload).base64url(assinatura)" />
              </Field>
            </div>
          ) : null}
          {claims ? (
            <div className="mt-2.5 rounded-xl border border-edge bg-panel-2/60 p-2.5 text-xs">
              <p className="flex flex-wrap items-center gap-1.5">
                <Badge tone={claimsExpired ? 'danger' : 'ok'}>{claimsExpired ? 'TOKEN EXPIRADO' : 'TOKEN VÁLIDO'}</Badge>
                <span className="font-mono text-[11px]">{claims.token_id}</span>
                <span className="text-[11px] text-muted">caso {claims.case_id} · {claims.jurisdiction}</span>
              </p>
              <p className="mt-1 text-[11px] text-slate-300">
                Janela: {fmtMs(claims.not_before_ms)} → {fmtMs(claims.expires_at_ms)}
              </p>
              {issued ? (
                <p className="mt-1 truncate font-mono text-[10px] text-muted" title={issued.token}>
                  token: {issued.token.slice(0, 64)}…
                </p>
              ) : null}
            </div>
          ) : (
            <p className="mt-2 text-[11px] text-muted">Nenhum token emitido nesta sessão.</p>
          )}
        </Panel>

        <div className="flex flex-col gap-3 md:col-span-2 xl:col-span-4">
          <Panel
            title="Ledger de Reversibilidade (tempo real)"
            subtitle="GET /api/v1/actions/pending — plano de rollback e TTL."
            actions={
              sim ? <SimulationTag /> : (
                <GhostButton type="button" onClick={() => void reloadLedger()} disabled={loadingLedger}>
                  {loadingLedger ? 'A atualizar…' : 'Atualizar'}
                </GhostButton>
              )
            }
          >
            {loadingLedger ? <Spinner label="A carregar ledger…" /> : null}
            {ledger.length === 0 && !loadingLedger ? (
              <EmptyState
                title="Ledger vazio"
                hint="Sem ações registadas para este tenant. Despacha uma ação ao lado."
              />
            ) : (
              <div className="max-h-40 overflow-auto">
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-panel/90 text-[10px] uppercase text-muted">
                    <tr>
                      <th className="pb-1.5 pr-2">Ação</th>
                      <th className="pb-1.5 pr-2">Alvo</th>
                      <th className="pb-1.5 pr-2">Estado</th>
                      <th className="pb-1.5">Rollback</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ledger.map((a) => (
                      <tr key={a.action_id} className="border-t border-edge/60">
                        <td className="py-1.5 pr-2">
                          <span className="font-mono text-[11px] text-accent">{a.action_id}</span>
                          <span className="block text-[11px]">{a.action_type}</span>
                        </td>
                        <td className="py-1.5 pr-2 font-mono text-[11px]">
                          {a.target}
                          <span className="block text-[10px] text-muted">
                            {a.case_id ?? '—'} · {a.expires_at_ms <= nowMs ? 'expirada' : fmtMs(a.expires_at_ms)}
                          </span>
                        </td>
                        <td className="py-1.5 pr-2">
                          <Badge tone={a.rolled_back ? 'warn' : 'ok'}>{a.rolled_back ? 'revertida' : 'ativa'}</Badge>
                        </td>
                        <td className="py-1.5">
                          <GhostButton
                            type="button"
                            disabled={a.rolled_back || busy === 'kill'}
                            onClick={() => void killSwitch({ action_id: a.action_id, reason: ksReason })}
                          >
                            Reverter
                          </GhostButton>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          <Panel
            title="Rollback / Kill-Switch Imediato"
            subtitle="Revoga token(s) do caso e chama RollbackAction no Core."
            actions={sim ? <SimulationTag /> : undefined}
          >
            <div className="rounded-xl border border-danger/50 bg-danger/10 p-3">
              <div className="flex flex-wrap items-end gap-2">
                <div className="min-w-40 flex-1">
                  <Field label="Motivo auditado do kill-switch" htmlFor="ks-reason">
                    <TextInput id="ks-reason" value={ksReason} onChange={(e) => setKsReason(e.target.value)} />
                  </Field>
                </div>
                <DangerButton
                  type="button"
                  disabled={busy === 'kill' || activeLedger.length === 0}
                  onClick={() => setConfirmKill(true)}
                >
                  {busy === 'kill' ? 'A reverter…' : 'KILL-SWITCH'}
                </DangerButton>
              </div>
              <p className="mt-1.5 text-[11px] text-muted">
                {activeLedger.length} ação(ões) ativa(s) · caso atual: <span className="font-mono">{caseId || '—'}</span>
                {claims ? <> · token <span className="font-mono">{claims.token_id}</span></> : null}
              </p>
              {confirmKill ? (
                <div className="mt-2.5 flex flex-wrap items-center gap-2" role="alert">
                  <span className="text-xs font-bold text-danger">
                    Confirmar reversão imediata do caso {caseId || '(sem caso)'}?
                  </span>
                  <DangerButton
                    type="button"
                    disabled={busy === 'kill'}
                    onClick={() => void killSwitch({
                      case_id: caseId.trim() || undefined,
                      token_id: claims?.token_id,
                      reason: ksReason,
                    })}
                  >
                    Sim, reverter tudo
                  </DangerButton>
                  <GhostButton type="button" onClick={() => setConfirmKill(false)}>
                    Cancelar
                  </GhostButton>
                </div>
              ) : null}
            </div>
          </Panel>
        </div>
      </div>
    </div>
  )
}

/** Banner âmbar do rascunho por voz (Olho Onírico §6.5) — só apresentação. */
function VoiceDraftBannerSlot() {
  const voice = useVoiceUi()
  if (!voice.draft) return null
  return (
    <div className="mb-1">
      <DraftBanner draft={voice.draft} />
    </div>
  )
}
