import type { ReactNode } from 'react'
import { cx } from '../lib/format'
import { useSession } from '../session/sessionContext'
import { SECTIONS } from './sections'
import type { SectionId } from './sections'

export function Layout({
  section, onSection, healthOk, children,
}: {
  section: SectionId
  onSection: (s: SectionId) => void
  healthOk: boolean | null
  children: ReactNode
}) {
  const { identity, mode, logout, setMode } = useSession()
  if (!identity) return null
  return (
    <div className="min-h-screen bg-ink text-slate-100">
      <header className="sticky top-0 z-20 border-b border-edge bg-panel/95 backdrop-blur">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-3 px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent font-black text-ink" aria-hidden="true">
              F
            </div>
            <div>
              <p className="text-sm font-black leading-tight">FCF · Centro de Comando SOC</p>
              <p className="text-[11px] text-muted">
                tenant <span className="font-mono text-slate-300">{identity.clientId}</span>
                {' · '}{identity.subject} ({identity.role}){identity.mfa ? ' · MFA' : ''}
              </p>
            </div>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <span
              className={cx(
                'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold',
                healthOk === null
                  ? 'border-edge text-muted'
                  : healthOk
                    ? 'border-ok/60 text-ok'
                    : 'border-danger/60 text-danger',
              )}
              title="GET /healthz do Control Plane"
            >
              <span className="h-2 w-2 rounded-full bg-current" />
              API {healthOk === null ? 'a verificar…' : healthOk ? 'online' : 'offline'}
            </span>
            <div className="flex overflow-hidden rounded-lg border border-edge" role="group" aria-label="Modo de dados">
              <button
                type="button"
                onClick={() => setMode('real')}
                aria-pressed={mode === 'real'}
                className={cx(
                  'px-3 py-1.5 text-xs font-bold',
                  mode === 'real' ? 'bg-accent text-ink' : 'bg-panel-2 text-slate-300 hover:text-white',
                )}
              >
                REAL
              </button>
              <button
                type="button"
                onClick={() => setMode('simulation')}
                aria-pressed={mode === 'simulation'}
                className={cx(
                  'px-3 py-1.5 text-xs font-bold',
                  mode === 'simulation' ? 'bg-warn text-ink' : 'bg-panel-2 text-slate-300 hover:text-white',
                )}
              >
                SIMULAÇÃO
              </button>
            </div>
            <button
              type="button"
              onClick={logout}
              className="rounded-lg border border-edge bg-panel-2 px-3 py-1.5 text-xs font-bold text-slate-200 hover:border-danger/60"
            >
              Terminar sessão
            </button>
          </div>
        </div>
        <nav className="mx-auto flex max-w-7xl flex-wrap gap-1 px-4 pb-3" aria-label="Secções do SOC">
          {SECTIONS.map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => onSection(s.id)}
              aria-current={section === s.id ? 'page' : undefined}
              title={s.hint}
              className={cx(
                'rounded-lg px-3 py-1.5 text-sm font-semibold transition',
                section === s.id
                  ? 'bg-accent text-ink'
                  : 'text-slate-300 hover:bg-panel-2 hover:text-white',
              )}
            >
              {s.label}
            </button>
          ))}
        </nav>
      </header>
      <main className="mx-auto max-w-7xl space-y-4 px-4 py-4">{children}</main>
      <footer className="mx-auto max-w-7xl px-4 pb-6 text-[11px] text-muted">
        FCF Dashboard · consome apenas o Control Plane <span className="font-mono">/api/v1</span>.
        Sem dados fabricados em modo REAL; qualquer dado sintético é marcado SIMULAÇÃO.
      </footer>
    </div>
  )
}
