import { useState } from 'react'
import { api } from '../../api/client'
import type { Edition, OnboardResult, PlanCode } from '../../api/types'
import {
  Banner, Badge, Field, GhostButton, Panel, PrimaryButton, Select,
  SimulationTag, Spinner, TextInput,
} from '../../components/ui'
import { useSession } from '../../session/sessionContext'

const PLANS: Array<{ id: PlanCode; label: string; desc: string }> = [
  { id: 'standard', label: 'Standard', desc: 'Core Defense · 25 agentes · retenção 1 ano' },
  { id: 'pro', label: 'Pro', desc: '+ Deception & ML Scoring · 100 agentes' },
  { id: 'enterprise', label: 'Enterprise', desc: '+ Forensics Pro · 1000 agentes · retenção 7 anos' },
]

const EDITIONS: Array<{ id: Edition; label: string; desc: string }> = [
  { id: 'standard_b2b', label: 'B2B padrão (standard_b2b)', desc: 'Sem Camada 3 — nenhuma contra-ofensiva externa' },
  { id: 'enterprise_defense', label: 'Enterprise Defense', desc: 'Camada 3 disponível com Gate Jurídico (4 olhos + token)' },
  { id: 'authorized_gov', label: 'Authorized Gov', desc: 'Camada 3 para clientes governamentais autorizados' },
]

const STEPS = ['1 · Tenant', '2 · Plano & edição', '3 · Admin & KMS', '4 · Primeiro agente']

/** Prompt 12 req. 1: guia passo-a-passo de onboarding + comando do 1º agente. */
export function OnboardingScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const [step, setStep] = useState(0)
  const [clientId, setClientId] = useState('')
  const [name, setName] = useState('')
  const [plan, setPlan] = useState<PlanCode>('standard')
  const [edition, setEdition] = useState<Edition>('standard_b2b')
  const [adminSubject, setAdminSubject] = useState('admin')
  const [coreEndpoint, setCoreEndpoint] = useState('127.0.0.1:50051')
  const [result, setResult] = useState<OnboardResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(false)

  const canOperate = identity?.role === 'admin' && identity?.mfa === true

  async function create() {
    if (!identity) return
    setBusy(true)
    setError(null)
    try {
      if (sim) {
        setResult({
          tenant: { client_id: clientId || 'sim-cliente', edition, kms_ref: `alias/fcf/${clientId || 'sim-cliente'}/kms`, admin_subject: adminSubject },
          automation_level: 'observe',
          plan: {
            client_id: clientId || 'sim-cliente', plan_code: plan, max_active_agents: 25,
            audit_retention_days: 365, forensics_retention_days: 90, modules: ['core_defense'],
          },
          install_command: `# SIMULAÇÃO — comando não enviado\nfcf-agent --config config/agent.yaml # client_id=${clientId || 'sim-cliente'}`,
          next_steps: ['SIMULAÇÃO: nada foi enviado à API.'],
        })
        setStep(3)
        return
      }
      const out = await api.createTenant(identity, {
        client_id: clientId.trim(), name: name.trim(), plan_code: plan,
        edition, admin_subject: adminSubject.trim(), core_endpoint: coreEndpoint.trim(),
      })
      setResult(out)
      setStep(3)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro no onboarding')
    } finally {
      setBusy(false)
    }
  }

  async function copyCmd() {
    if (!result) return
    try {
      await navigator.clipboard.writeText(result.install_command)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch {
      setError('Não foi possível copiar (permissão do browser). Seleciona o texto manualmente.')
    }
  }


  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-xl font-black">Onboarding Comercial de Tenant</h1>
        {sim ? <SimulationTag /> : null}
        <Badge tone="accent">nasce em observe (INV-1/INV-5)</Badge>
      </div>
      {error ? <Banner tone="warn">Control Plane: {error}</Banner> : null}
      {!sim && !canOperate ? (
        <Banner tone="warn">
          Provisionar tenants exige sessão <strong>admin com MFA</strong> (operador da plataforma).
          A tua sessão ({identity?.role ?? '—'}) pode apenas ver este guia.
        </Banner>
      ) : null}
      <ol className="flex flex-wrap gap-2" aria-label="Passos de onboarding">
        {STEPS.map((label, i) => (
          <li key={label}>
            <Badge tone={step >= i ? 'accent' : 'neutral'}>{label}</Badge>
          </li>
        ))}
      </ol>

      {step === 0 ? (
        <Panel title="Passo 1 — Identificar a organização" subtitle="O client_id é a chave estável do tenant (JWT, agentes, forensics).">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="client_id (slug a-z0-9_-)" htmlFor="ob-client">
              <TextInput id="ob-client" value={clientId} onChange={(e) => setClientId(e.target.value)} placeholder="acme-corp" autoFocus />
            </Field>
            <Field label="Nome da organização" htmlFor="ob-name">
              <TextInput id="ob-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="ACME Lda" />
            </Field>
          </div>
          <div className="mt-4">
            <PrimaryButton type="button" disabled={!clientId.trim()} onClick={() => setStep(1)}>
              Continuar
            </PrimaryButton>
          </div>
        </Panel>
      ) : null}

      {step === 1 ? (
        <Panel title="Passo 2 — Plano, quotas, módulos e edição jurídica" subtitle="A edição padrão B2B não expõe a Camada 3 (contra-ofensiva externa).">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Plano" htmlFor="ob-plan">
              <Select id="ob-plan" value={plan} onChange={(e) => setPlan(e.target.value as PlanCode)}>
                {PLANS.map((p) => <option key={p.id} value={p.id}>{p.label} — {p.desc}</option>)}
              </Select>
            </Field>
            <Field label="Edição (separação jurídica)" htmlFor="ob-edition">
              <Select id="ob-edition" value={edition} onChange={(e) => setEdition(e.target.value as Edition)}>
                {EDITIONS.map((ed) => <option key={ed.id} value={ed.id}>{ed.label} — {ed.desc}</option>)}
              </Select>
            </Field>
          </div>
          {edition === 'standard_b2b' ? (
            <Banner tone="info">
              Edição comercial padrão: <strong>nenhuma ação fora do perímetro</strong> é exposta nem executável
              (a API recusa tokens legais e o Core volta a verificar). Ver SECURITY.md.
            </Banner>
          ) : null}
          <div className="mt-4 flex gap-2">
            <GhostButton type="button" onClick={() => setStep(0)}>Voltar</GhostButton>
            <PrimaryButton type="button" onClick={() => setStep(2)}>Continuar</PrimaryButton>
          </div>
        </Panel>
      ) : null}

      {step === 2 ? (
        <Panel title="Passo 3 — Admin inicial e chave dedicada" subtitle="Utilizador admin do tenant + referência KMS dedicada (nunca material de chave no servidor).">
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Sub do admin inicial" htmlFor="ob-admin">
              <TextInput id="ob-admin" value={adminSubject} onChange={(e) => setAdminSubject(e.target.value)} placeholder="ciso@acme" />
            </Field>
            <Field label="Endpoint do Core (agente)" htmlFor="ob-core">
              <TextInput id="ob-core" value={coreEndpoint} onChange={(e) => setCoreEndpoint(e.target.value)} placeholder="core.empresa:50051" />
            </Field>
          </div>
          <p className="mt-2 text-xs text-muted">
            Referência KMS que será criada: <span className="font-mono">alias/fcf/{clientId.trim().toLowerCase() || '…'}/kms</span>
          </p>
          <div className="mt-4 flex gap-2">
            <GhostButton type="button" onClick={() => setStep(1)}>Voltar</GhostButton>
            <PrimaryButton type="button" onClick={() => void create()} disabled={busy || (!sim && !canOperate)}>
              {busy ? 'A provisionar…' : sim ? 'Simular provisionamento' : 'Criar tenant (observe)'}
            </PrimaryButton>
          </div>
          {busy ? <Spinner label="A provisionar tenant no Control Plane…" /> : null}
        </Panel>
      ) : null}

      {step === 3 && result ? (
        <Panel title="Passo 4 — Primeiro agente" subtitle="Copia o comando, instala o fcf-agent e confirma a telemetria em Agentes. A postura fica em observe até validares.">
          <div className="flex flex-wrap gap-2">
            <Badge tone="ok">tenant: {result.tenant.client_id}</Badge>
            <Badge tone="accent">postura: {result.automation_level}</Badge>
            <Badge tone="neutral">edição: {result.tenant.edition}</Badge>
            <Badge tone="neutral">plano: {String(result.plan.plan_code)}</Badge>
          </div>
          <p className="mt-3 text-xs text-muted">
            KMS dedicada: <span className="font-mono">{result.tenant.kms_ref}</span>
            {' · '}admin inicial: <span className="font-mono">{result.tenant.admin_subject}</span>
          </p>
          <pre className="mt-3 overflow-auto rounded-xl border border-edge bg-black/60 p-3 font-mono text-xs text-slate-100">{result.install_command}</pre>
          <div className="mt-3 flex gap-2">
            <PrimaryButton type="button" onClick={() => void copyCmd()}>{copied ? 'Copiado ✓' : 'Copiar comando'}</PrimaryButton>
            <GhostButton type="button" onClick={() => { setResult(null); setStep(0) }}>Novo tenant</GhostButton>
          </div>
          <ul className="mt-3 space-y-1 text-xs text-slate-300">
            {result.next_steps.map((s) => <li key={s}>• {s}</li>)}
          </ul>
          <p className="mt-3 text-[11px] text-muted">
            Alternativa sem browser: <span className="font-mono">infra/scripts/fcf-provision-tenant.sh --client-id {result.tenant.client_id}</span>
          </p>
        </Panel>
      ) : null}
    </div>
  )
}

