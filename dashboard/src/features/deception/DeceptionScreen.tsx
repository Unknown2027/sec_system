import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import type { Canary, OptIn, OptInModule, OptInsResponse } from '../../api/types'
import {
  Badge, Banner, EmptyState, GhostButton, Panel, PrimaryButton, Select, Spinner,
  SimulationTag, TextInput, Field,
} from '../../components/ui'
import { fmtMs } from '../../lib/format'
import { canaryLabel } from '../../lib/domain'
import { useSession } from '../../session/sessionContext'
import { SIM_CANARIES } from '../../sim/simData'

const MODULES: Array<{ id: OptInModule; label: string; desc: string }> = [
  { id: 'ueba', label: 'UEBA', desc: 'Análise comportamental de utilizadores e entidades.' },
  { id: 'dlp', label: 'DLP', desc: 'Prevenção de perda de dados / exfiltração.' },
  { id: 'network_traffic', label: 'Telemetria de rede', desc: 'Tráfego e fluxos de rede (trio anti-CGNAT).' },
]

const CANARY_KINDS = ['canary', 'canary_file', 'canary_token', 'honeypot', 'tarpit_port']

export function DeceptionScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [loading, setLoading] = useState(!sim)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [optins, setOptins] = useState<Record<OptInModule, OptIn>>({
    ueba: { enabled: false }, dlp: { enabled: false }, network_traffic: { enabled: false },
  })
  const [consent, setConsent] = useState<Record<OptInModule, string>>({
    ueba: '', dlp: '', network_traffic: '',
  })
  const [canaries, setCanaries] = useState<Canary[]>(sim ? SIM_CANARIES : [])
  const [kind, setKind] = useState('canary_file')
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (sim || !identity) return
    try {
      const [o, c] = await Promise.all([api.getOptIns(identity), api.getCanaries(identity)])
      setOptins(o.optins as OptInsResponse['optins'])
      setCanaries(c.canaries)
      setLoading(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao carregar opt-ins/canaries')
      setLoading(false)
    }
  }, [identity, sim])

  async function reload() {
    setLoading(true)
    setError(null)
    await load()
  }

  useEffect(() => {
    let cancelled = false
    void (async () => {
      if (!cancelled) await load()
    })()
    return () => {
      cancelled = true
    }
  }, [load])

  async function toggle(module: OptInModule, enabled: boolean) {
    if (!identity) return
    setBusy(module)
    setError(null)
    setNotice(null)
    try {
      const ref = consent[module]?.trim() ?? ''
      if (sim) {
        setOptins((prev) => ({ ...prev, [module]: { enabled, consent_record_ref: ref || undefined } }))
        setNotice(`SIMULAÇÃO: ${module} ${enabled ? 'ativado' : 'desativado'} localmente (consent=${ref || '—'}).`)
        return
      }
      const r = await api.putOptIn(identity, module, { enabled, consent_record_ref: ref })
      setOptins((prev) => ({ ...prev, [module]: r.optin }))
      setNotice(`${module}: ${r.optin.enabled ? 'ativado' : 'desativado'}${r.optin.consent_record_ref ? ` com consentimento ${r.optin.consent_record_ref}` : ''}.`)
    } catch (e) {
      // INV-1: sem consent_record_ref válido a API recusa ativar.
      setError(e instanceof Error ? e.message : 'Opt-in recusado')
    } finally {
      setBusy(null)
    }
  }

  async function createCanary() {
    if (!identity || !target.trim()) return
    setBusy('create-canary')
    setError(null)
    try {
      if (sim) {
        setCanaries((prev) => [
          ...prev,
          {
            id: `can-sim-${Date.now()}`, client_id: identity.clientId, kind,
            target: target.trim(), active: true, created_at_ms: Date.now(),
          },
        ])
        setTarget('')
        setNotice('SIMULAÇÃO: canary criado localmente.')
        return
      }
      const c = await api.createCanary(identity, kind, target.trim(), true)
      setCanaries((prev) => [...prev, c])
      setTarget('')
      setNotice(`Canary criado: ${c.id} (${canaryLabel(c.kind)})`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao criar canary')
    } finally {
      setBusy(null)
    }
  }

  async function removeCanary(id: string) {
    if (!identity) return
    if (sim) {
      setCanaries((prev) => prev.filter((c) => c.id !== id))
      return
    }
    try {
      await api.deleteCanary(identity, id)
      setCanaries((prev) => prev.filter((c) => c.id !== id))
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao remover canary')
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-xl font-black">2 · Módulos Opt-in e Cyber Deception</h1>
        {sim ? <SimulationTag /> : null}
      </div>
      {error ? <Banner tone="warn">Control Plane: {error}</Banner> : null}
      {notice ? <Banner tone="ok">{notice}</Banner> : null}
      {loading ? <Spinner label="A carregar opt-ins e canaries…" /> : null}

      <Panel
        title="Módulos opt-in (INV-1)"
        subtitle="Ativar exige consent_record_ref válido registado. Sem consentimento, a API recusa."
        actions={sim ? <SimulationTag /> : undefined}
      >
        <div className="grid gap-3 md:grid-cols-3">
          {MODULES.map((m) => {
            const o = optins[m.id]
            return (
              <div key={m.id} className="rounded-xl border border-edge bg-panel-2/60 p-3">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="font-bold">{m.label}</h3>
                  <Badge tone={o?.enabled ? 'ok' : 'neutral'}>{o?.enabled ? 'ATIVO' : 'inativo'}</Badge>
                </div>
                <p className="mt-1 text-xs text-muted">{m.desc}</p>
                <div className="mt-3">
                  <Field label={`consent_record_ref (${m.id})`} htmlFor={`consent-${m.id}`}>
                    <TextInput
                      id={`consent-${m.id}`}
                      value={consent[m.id]}
                      onChange={(e) => setConsent((prev) => ({ ...prev, [m.id]: e.target.value }))}
                      placeholder="ex.: consent:2026-001-rgpd"
                    />
                  </Field>
                </div>
                {o?.consent_record_ref ? (
                  <p className="mt-2 break-all text-[11px] text-muted">
                    Registado: <span className="font-mono text-slate-300">{o.consent_record_ref}</span>
                  </p>
                ) : null}
                <div className="mt-3 flex gap-2">
                  <PrimaryButton type="button" disabled={busy === m.id || o?.enabled} onClick={() => void toggle(m.id, true)}>
                    Ativar
                  </PrimaryButton>
                  <GhostButton type="button" disabled={busy === m.id || !o?.enabled} onClick={() => void toggle(m.id, false)}>
                    Desativar
                  </GhostButton>
                </div>
              </div>
            )
          })}
        </div>
      </Panel>

      <Panel
        title="Canary files, tokens, portas armadilhadas e tarpits"
        subtitle="Armadilhas de deception ativas no tenant. Um toque num canary é sinal de alta confiança."
        actions={sim ? <SimulationTag /> : undefined}
      >
        {canaries.length === 0 ? (
          <EmptyState
            title="Nenhum canary/honeypot ativo"
            hint="Cria o primeiro canary abaixo (ficheiro, token, honeypot ou porta tarpit)."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-muted">
                <tr>
                  <th className="pb-2 pr-3">Tipo</th>
                  <th className="pb-2 pr-3">Alvo</th>
                  <th className="pb-2 pr-3">Estado</th>
                  <th className="pb-2 pr-3">Criado</th>
                  <th className="pb-2">Ações</th>
                </tr>
              </thead>
              <tbody>
                {canaries.map((c) => (
                  <tr key={c.id} className="border-t border-edge/60">
                    <td className="py-2 pr-3">
                      <Badge tone="accent">{canaryLabel(c.kind)}</Badge>
                      <span className="ml-2 font-mono text-[11px] text-muted">{c.id}</span>
                    </td>
                    <td className="max-w-64 truncate py-2 pr-3 font-mono text-xs" title={c.target}>{c.target}</td>
                    <td className="py-2 pr-3">
                      <Badge tone={c.active ? 'ok' : 'neutral'}>{c.active ? 'ativo' : 'inativo'}</Badge>
                    </td>
                    <td className="py-2 pr-3 text-xs text-muted">{fmtMs(c.created_at_ms)}</td>
                    <td className="py-2">
                      <GhostButton type="button" onClick={() => void removeCanary(c.id)}>Remover</GhostButton>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        <div className="mt-4 grid gap-3 border-t border-edge pt-4 md:grid-cols-[1fr_2fr_auto] md:items-end">
          <Field label="Tipo de armadilha" htmlFor="canary-kind">
            <Select id="canary-kind" value={kind} onChange={(e) => setKind(e.target.value)}>
              {CANARY_KINDS.map((k) => (
                <option key={k} value={k}>{canaryLabel(k)}</option>
              ))}
            </Select>
          </Field>
          <Field label="Alvo (ficheiro, token ou host:porta)" htmlFor="canary-target">
            <TextInput
              id="canary-target"
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder="ex.: \\DC01\Financeiro\salarios.xlsx ou 10.0.0.9:2323"
            />
          </Field>
          <PrimaryButton type="button" onClick={() => void createCanary()} disabled={!target.trim() || busy === 'create-canary'}>
            {busy === 'create-canary' ? 'A criar…' : 'Criar canary'}
          </PrimaryButton>
        </div>
        {!sim ? (
          <div className="mt-3">
            <GhostButton type="button" onClick={() => void reload()} disabled={loading}>Recarregar canaries</GhostButton>
          </div>
        ) : null}
      </Panel>
    </div>
  )
}
