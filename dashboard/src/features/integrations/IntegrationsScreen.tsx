import { useCallback, useEffect, useState } from 'react'
import { api } from '../../api/client'
import type { IntegrationConnector, IntegrationDelivery, IntegrationKind } from '../../api/types'
import {
  Badge, Banner, EmptyState, Field, GhostButton, Panel, PrimaryButton, Select, Spinner,
  SimulationTag, TextInput,
} from '../../components/ui'
import { useSession } from '../../session/sessionContext'

const KINDS: Array<{ id: IntegrationKind; label: string; hint: string }> = [
  { id: 'webhook', label: 'Webhook (SOAR/tickets)', hint: 'XSOAR, Shuffle, Tines, Jira, ServiceNow — HMAC-SHA256' },
  { id: 'syslog', label: 'Syslog RFC 5424', hint: 'Splunk / Elastic / Sentinel via HTTPS' },
  { id: 'cef', label: 'CEF', hint: 'Splunk / QRadar / Sentinel' },
  { id: 'leef', label: 'LEEF', hint: 'QRadar' },
  { id: 'slack', label: 'Slack', hint: 'Alertas em canal' },
  { id: 'teams', label: 'Microsoft Teams', hint: 'Webhook de canal' },
  { id: 'pagerduty', label: 'PagerDuty', hint: 'Events API v2' },
  { id: 'email', label: 'E-mail SMTP', hint: 'Alertas por e-mail' },
]

function statusTone(s: string): 'ok' | 'danger' | 'warn' | 'neutral' {
  if (s === 'delivered') return 'ok'
  if (s === 'dead_letter') return 'danger'
  if (s === 'failed' || s === 'queued') return 'warn'
  return 'neutral'
}

export function IntegrationsScreen() {
  const { identity, mode } = useSession()
  const sim = mode === 'simulation'
  const isAdmin = identity?.role === 'admin'
  const [loading, setLoading] = useState(!sim)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [items, setItems] = useState<IntegrationConnector[]>(sim ? [] : [])
  const [deliveries, setDeliveries] = useState<IntegrationDelivery[]>([])
  const [deadLetters, setDeadLetters] = useState<IntegrationDelivery[]>([])
  const [kind, setKind] = useState<IntegrationKind>('webhook')
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [secret, setSecret] = useState('')
  const [minSev, setMinSev] = useState(1)
  const [events, setEvents] = useState('incident.created,incident.updated')
  const [smtpHost, setSmtpHost] = useState('')
  const [smtpTo, setSmtpTo] = useState('')
  const [saving, setSaving] = useState(false)
  const [testingId, setTestingId] = useState<string | null>(null)

  const load = useCallback(async () => {
    if (sim || !identity) return
    try {
      const [a, b, c] = await Promise.all([
        api.listIntegrations(identity), api.listDeliveries(identity), api.deadLetters(identity),
      ])
      setItems(a.integrations ?? [])
      setDeliveries(b.deliveries ?? [])
      setDeadLetters(c.dead_letters ?? [])
      setLoading(false)
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao carregar integrações')
      setLoading(false)
    }
  }, [identity, sim])

  useEffect(() => {
    void load()
  }, [load])

  async function create() {
    if (!identity) return
    setSaving(true); setError(null); setNotice(null)
    try {
      const body = {
        name: name.trim(), kind, enabled: true,
        ...(kind === 'email'
          ? { smtp_host: smtpHost.trim(), smtp_to: smtpTo.split(',').map((s) => s.trim()).filter(Boolean) }
          : { url: url.trim() }),
        min_severity: minSev,
        events: events.split(',').map((s) => s.trim()).filter(Boolean),
        ...(secret.trim() ? { secret: secret.trim() } : {}),
      }
      const created = await api.createIntegration(identity, body)
      setItems((prev) => [...prev, created])
      setName(''); setUrl(''); setSecret('')
      setNotice(`Conector criado: ${created.name} (${created.kind}).`)
      await load()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao criar integração')
    } finally {
      setSaving(false)
    }
  }

  async function testConnection(id: string) {
    if (!identity) return
    setTestingId(id); setError(null); setNotice(null)
    try {
      const r = await api.testIntegration(identity, id)
      setNotice(r.status === 'delivered'
        ? `Teste entregue (HTTP ${r.http_status}).`
        : `Teste falhou: ${r.error || 'sem detalhe'} (HTTP ${r.http_status}).`)
      await load()
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro no teste de conexão')
    } finally {
      setTestingId(null)
    }
  }

  async function remove(id: string) {
    if (!identity) return
    try {
      await api.deleteIntegration(identity, id)
      setItems((prev) => prev.filter((c) => c.id !== id))
      setNotice('Conector removido.')
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Erro ao remover')
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <h1 className="text-xl font-black">Integrações SIEM, SOAR e Alertas</h1>
        {sim ? <SimulationTag /> : null}
        <Badge tone="accent">client_id = {identity?.clientId}</Badge>
        {!sim && !isAdmin ? <Badge tone="warn">apenas admin configura</Badge> : null}
      </div>
      {error ? <Banner tone="danger">Control Plane: {error}</Banner> : null}
      {notice ? <Banner tone="ok">{notice}</Banner> : null}
      {loading ? <Spinner label="A carregar integrações…" /> : null}

      <Panel title="Conectores configurados" subtitle="SIEM (Syslog/CEF/LEEF), webhooks SOAR/tickets e alertas por severidade mínima." actions={sim ? <SimulationTag /> : undefined}>
        {items.length === 0 ? (
          <EmptyState title="Nenhum conector configurado" hint="Cria o primeiro conector abaixo." />
        ) : (
          <ul className="space-y-2">
            {items.map((c) => (
              <li key={c.id} className="flex flex-wrap items-center gap-2 rounded-xl border border-edge bg-panel-2/50 px-3 py-2 text-sm">
                <span className="font-bold text-slate-100">{c.name}</span>
                <Badge tone="accent">{c.kind}</Badge>
                <Badge tone={c.enabled ? 'ok' : 'neutral'}>{c.enabled ? 'ativo' : 'inativo'}</Badge>
                <span className="text-xs text-muted">min_severity={c.min_severity}{c.has_secret ? ' · segredo guardado' : ''}</span>
                {c.url ? <span className="max-w-full truncate font-mono text-[11px] text-muted">{c.url}</span> : null}
                <span className="ml-auto flex gap-2">
                  <GhostButton type="button" onClick={() => void testConnection(c.id)} disabled={testingId === c.id || sim}>
                    {testingId === c.id ? 'A testar…' : 'Testar conexão'}
                  </GhostButton>
                  <GhostButton type="button" onClick={() => void remove(c.id)} disabled={sim}>Remover</GhostButton>
                </span>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      {isAdmin ? (
        <Panel title="Novo conector" subtitle="Webhooks assinados (HMAC-SHA256) para SOARs/tickets; Syslog/CEF/LEEF para SIEM; alertas por severidade mínima." actions={sim ? <SimulationTag /> : undefined}>
          <div className="grid gap-3 md:grid-cols-2">
            <Field label="Nome" htmlFor="int-name">
              <TextInput id="int-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="XSOAR prod" />
            </Field>
            <Field label="Tipo" htmlFor="int-kind">
              <Select id="int-kind" value={kind} onChange={(e) => setKind(e.target.value as IntegrationKind)}>
                {KINDS.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}
              </Select>
            </Field>
            {kind === 'email' ? (
              <>
                <Field label="SMTP host" htmlFor="int-smtp-host">
                  <TextInput id="int-smtp-host" value={smtpHost} onChange={(e) => setSmtpHost(e.target.value)} placeholder="smtp.corp" />
                </Field>
                <Field label="Destinatários (vírgulas)" htmlFor="int-smtp-to">
                  <TextInput id="int-smtp-to" value={smtpTo} onChange={(e) => setSmtpTo(e.target.value)} placeholder="soc@corp,oncall@corp" />
                </Field>
              </>
            ) : (
              <Field label="URL (https)" htmlFor="int-url">
                <TextInput id="int-url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://exfil.corp/hook" />
              </Field>
            )}
            <Field label="Severidade mínima (0 INFO, 1 WARNING, 2 CRITICAL)" htmlFor="int-minsev">
              <Select id="int-minsev" value={String(minSev)} onChange={(e) => setMinSev(Number(e.target.value))}>
                <option value="0">0 — INFO</option>
                <option value="1">1 — WARNING</option>
                <option value="2">2 — CRITICAL</option>
              </Select>
            </Field>
            <Field label="Tipos de evento (vírgulas: incident.created, incident.updated, audit, test)" htmlFor="int-events">
              <TextInput id="int-events" value={events} onChange={(e) => setEvents(e.target.value)} />
            </Field>
            <Field label="Segredo (webhook HMAC / SMTP password) — guardado cifrado" htmlFor="int-secret">
              <TextInput id="int-secret" value={secret} onChange={(e) => setSecret(e.target.value)} />
            </Field>
            <div className="flex flex-wrap items-end gap-2 md:col-span-2">
              <PrimaryButton type="button" onClick={() => void create()} disabled={saving || !name.trim() || (!url.trim() && kind !== 'email')}>
                {saving ? 'A guardar…' : 'Criar conector'}
              </PrimaryButton>
            </div>
          </div>
        </Panel>
      ) : null}

      <Panel title="Histórico de entregas" subtitle="Tentativas dos últimos envios (estatus queued|delivered|failed|dead_letter)." actions={sim ? <SimulationTag /> : undefined}>
        {deliveries.length === 0 ? (
          <EmptyState title="Sem entregas registadas" hint="O histórico aparece depois de criar e testar um conector." />
        ) : (
          <table className="w-full text-left border-collapse border border-edge text-xs text-muted">
            <thead><tr><th className="pb-2">Evento</th><th className="pb-2">Conector</th><th className="pb-2">Status</th><th className="pb-2">Tentativas</th><th className="pb-2">HTTP</th><th className="pb-2">Erro</th></tr></thead>
            <tbody className="divide-y divide-edge">
              {deliveries.map((d) => (
                <tr key={d.id} className="bg-panel-2/30 hover:bg-panel-2/50">
                  <td className="py-2 font-mono text-[11px]">{d.event_type}</td>
                  <td className="py-2 font-mono text-[11px]">{d.connector_id}</td>
                  <td className="py-2"><Badge tone={statusTone(d.status)}>{d.status}</Badge></td>
                  <td className="py-2">{d.attempts}</td>
                  <td className="py-2">{d.http_status ?? '-'}</td>
                  <td className="py-2">{d.error ?? '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <Panel title="Dead Letter Queue" subtitle="Mensagens esgotadas (após 5 tentativas). Falhas permanentes não são descartadas silenciosamente." actions={sim ? <SimulationTag /> : undefined}>
        {deadLetters.length === 0 ? (
          <EmptyState title="DLQ vazia" hint="Falhas definitivas aparecem aqui." />
        ) : (
          <ul className="space-y-2">
            {deadLetters.map((d) => (
              <li key={d.id} className="flex items-center justify-between rounded-xl border border-danger/50 bg-danger/10 px-3 py-2 text-sm">
                <div>
                  <span className="font-bold text-danger">{d.event_type}</span> <span className="text-xs muted">{d.connector_id}</span>
                  <p className="mt-1 text-xs text-muted">{d.error ?? 'sem erro registado'}</p>
                </div>
                <span className="text-xs font-mono text-muted">{d.attempts} tentativas · {new Date(d.created_at_ms).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        )}
      </Panel>

      <p className="mt-2 text-[11px] text-muted">
        {sim ? 'Modo SIMULAÇÃO: nada é enviado ao Control Plane. Os conetores são mantidos apenas na sessão.' : 'Os segredos (webhook HMAC / SMTP password) são cifrados em repouso e nunca devolvidos na resposta HTTP.'}
      </p>
    </div>
  )
}



