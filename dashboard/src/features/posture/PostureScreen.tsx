import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import type { AutomationLevel, FeatureFlags } from '../../api/types'
import {
  Banner, Badge, EmptyState, GhostButton, Panel, PrimaryButton, Select, Spinner,
  SimulationTag, TextInput, Field,
} from '../../components/ui'
import { layersFor } from '../../lib/domain'
import { useSession } from '../../session/sessionContext'
import { SIM_PROTECTED } from '../../sim/simData'

const JURISDICTIONS = [
  { id: 'RGPD', label: 'RGPD (UE) — Proteção de Dados' },
  { id: 'LGPD', label: 'LGPD (BR) — Proteção de Dados' },
  { id: 'NIS2', label: 'NIS2 (UE) — Cibersegurança / infraestruturas essenciais' },
  { id: 'CCPA', label: 'CCPA/CPRA (EUA-CA)' },
  { id: 'PIPEDA', label: 'PIPEDA (CA)' },
  { id: 'outro', label: 'Outro / não especificado' },
]

const LEVELS: Array<{ id: AutomationLevel; label: string; desc: string }> = [
  { id: 'observe', label: 'Defesa Passiva (observe)', desc: 'Só observa e regista. Nunca executa ações.' },
  { id: 'dry_run', label: 'Simulação (dry_run)', desc: 'Regista decisões e planos de reversão sem executar no endpoint.' },
  { id: 'auto_contain', label: 'Contenção Automática (auto_contain)', desc: 'Despacha ações ao fcf-core (com TTL e rollback).' },
]

export function PostureScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [loading, setLoading] = useState(!sim)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [level, setLevel] = useState<AutomationLevel>('observe')
  const [flags, setFlags] = useState<FeatureFlags | null>(null)
  const [protectedAssets, setProtectedAssets] = useState<string[]>(sim ? SIM_PROTECTED : [])
  const [jurisdiction, setJurisdiction] = useState('RGPD')
  const [newAsset, setNewAsset] = useState('')
  const [saving, setSaving] = useState(false)

  const load = useCallback(async () => {
    if (sim || !identity) return
    try {
      const [p, f, prot] = await Promise.all([
        api.getPosture(identity),
        api.getFeatureFlags(identity),
        api.getProtected(identity),
      ])
      setLevel(p.automation_level)
      setFlags(f)
      setProtectedAssets(prot.protected_assets)
      setLoading(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao carregar postura')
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

  async function saveLevel() {
    if (!identity) return
    setSaving(true)
    setError(null)
    setNotice(null)
    try {
      if (sim) {
        setNotice(`SIMULAÇÃO: postura registada localmente como ${level} (nada foi enviado à API).`)
        return
      }
      const p = await api.putPosture(identity, level)
      setLevel(p.automation_level)
      setNotice(`Postura atualizada para ${p.automation_level} (jurisdição ${jurisdiction}).`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao guardar postura')
    } finally {
      setSaving(false)
    }
  }

  async function addAsset() {
    const asset = newAsset.trim()
    if (!asset || !identity) return
    if (sim) {
      setProtectedAssets((prev) => [...prev, asset.toLowerCase()])
      setNewAsset('')
      setNotice(`SIMULAÇÃO: ativo ${asset} marcado como protegido localmente.`)
      return
    }
    try {
      const r = await api.addProtected(identity, asset)
      setProtectedAssets(r.protected_assets)
      setNewAsset('')
      setNotice(`Ativo protegido adicionado: ${asset}`)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao adicionar ativo')
    }
  }

  async function removeAsset(asset: string) {
    if (!identity) return
    if (sim) {
      setProtectedAssets((prev) => prev.filter((a) => a !== asset))
      return
    }
    try {
      const r = await api.deleteProtected(identity, asset)
      setProtectedAssets(r.protected_assets)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao remover ativo')
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-lg font-black">1 · Onboarding e Postura por Organização</h1>
        {sim ? <SimulationTag /> : null}
        <Badge tone="accent">client_id = {identity?.clientId}</Badge>
      </div>
      {error ? <Banner tone="warn">Control Plane: {error} — verifica JWT, rede e tenant.</Banner> : null}
      {notice ? <Banner tone="ok">{notice}</Banner> : null}
      {loading ? <Spinner label="A carregar postura do Control Plane…" /> : null}

      <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-12">
        <Panel
          title="Jurisdição / compliance"
          subtitle="Enquadramento legal da organização (Gate Jurídico)."
          actions={sim ? <SimulationTag /> : undefined}
          className="xl:col-span-3"
        >
          <Field label="Jurisdição principal" htmlFor="jurisdiction">
            <Select id="jurisdiction" value={jurisdiction} onChange={(e) => setJurisdiction(e.target.value)}>
              {JURISDICTIONS.map((j) => (
                <option key={j.id} value={j.id}>{j.label}</option>
              ))}
            </Select>
          </Field>
          <p className="mt-2.5 text-xs text-muted">
            Framework selecionado: <strong className="text-slate-200">{jurisdiction}</strong>.
            Em modo REAL é persistido ao emitir tokens legais.
          </p>
        </Panel>

        <Panel
          title="Modo de resposta por camada"
          subtitle="Defesa Passiva → Deception → Contenção → Active Response."
          actions={sim ? <SimulationTag /> : undefined}
          className="xl:col-span-5"
        >
          <div className="grid gap-2 sm:grid-cols-3">
            {LEVELS.map((l) => (
              <label
                key={l.id}
                className={`cursor-pointer rounded-xl border p-2.5 transition ${
                  level === l.id ? 'border-accent bg-accent/10' : 'border-edge bg-panel-2/50 hover:border-accent/50'
                }`}
              >
                <input
                  type="radio"
                  name="automation_level"
                  value={l.id}
                  checked={level === l.id}
                  onChange={() => setLevel(l.id)}
                  className="mb-1.5 accent-sky-400"
                />
                <span className="block text-xs font-bold leading-snug">{l.label}</span>
                <span className="mt-1 block text-[11px] leading-snug text-muted">{l.desc}</span>
              </label>
            ))}
          </div>
          <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
            {layersFor(level).map((layer) => (
              <Badge key={layer} tone="neutral">{layer}</Badge>
            ))}
          </div>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <PrimaryButton type="button" onClick={() => void saveLevel()} disabled={saving}>
              {saving ? 'A guardar…' : 'Guardar postura'}
            </PrimaryButton>
            {!sim ? (
              <GhostButton type="button" onClick={() => void reload()} disabled={loading}>
                Recarregar do Control Plane
              </GhostButton>
            ) : null}
          </div>
          {flags ? (
            <p className="mt-2 break-all text-[11px] text-muted">
              Flags: <span className="font-mono">{JSON.stringify(flags)}</span>
            </p>
          ) : null}
        </Panel>

        <Panel
          title="Ativos Críticos Protegidos"
          subtitle="Nunca isolados/bloqueados pela automação."
          actions={sim ? <SimulationTag /> : undefined}
          className="md:col-span-2 xl:col-span-4 justify-between"
        >
          {protectedAssets.length === 0 ? (
            <EmptyState
              title="Nenhum ativo protegido registado"
              hint="Adiciona hosts/IPs críticos (ex.: dc01, 10.0.0.10)."
            />
          ) : (
            <ul className="flex max-h-32 flex-wrap gap-1.5 overflow-y-auto pr-1">
              {protectedAssets.map((a) => (
                <li key={a} className="inline-flex items-center gap-1 rounded-full border border-danger/50 bg-danger/10 px-2.5 py-1 text-xs font-semibold text-slate-100">
                  <span className="font-mono">{a}</span>
                  <button
                    type="button"
                    onClick={() => void removeAsset(a)}
                    aria-label={`Remover ativo protegido ${a}`}
                    className="ml-1 rounded-full px-1 text-danger hover:bg-danger/20"
                  >
                    ×
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div className="mt-3 flex flex-wrap items-end gap-2 border-t border-edge/60 pt-2.5">
            <div className="min-w-44 flex-1">
              <Field label="Novo ativo protegido (host ou IP)" htmlFor="new-asset">
                <TextInput
                  id="new-asset"
                  value={newAsset}
                  onChange={(e) => setNewAsset(e.target.value)}
                  placeholder="dc01 ou 10.0.0.10"
                  onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void addAsset() } }}
                />
              </Field>
            </div>
            <PrimaryButton type="button" onClick={() => void addAsset()} disabled={!newAsset.trim()}>
              Proteger ativo
            </PrimaryButton>
          </div>
        </Panel>
      </div>
    </div>
  )
}
