import type { ReactNode } from 'react'
import { cx } from '../lib/format'

export function Banner({
  tone, children,
}: { tone: 'danger' | 'warn' | 'info' | 'ok'; children: ReactNode }) {
  const styles = {
    danger: 'border-danger/60 bg-danger/10 text-danger',
    warn: 'border-warn/60 bg-warn/10 text-warn',
    info: 'border-accent/50 bg-accent/10 text-slate-200',
    ok: 'border-ok/60 bg-ok/10 text-ok',
  } as const
  return (
    <div role="status" className={cx('rounded-lg border px-3 py-2 text-sm', styles[tone])}>
      {children}
    </div>
  )
}

export function Badge({
  tone = 'neutral', children,
}: { tone?: 'neutral' | 'danger' | 'warn' | 'ok' | 'accent'; children: ReactNode }) {
  const styles = {
    neutral: 'border-edge bg-panel-2 text-slate-300',
    danger: 'border-danger/60 bg-danger/15 text-danger',
    warn: 'border-warn/60 bg-warn/15 text-warn',
    ok: 'border-ok/60 bg-ok/15 text-ok',
    accent: 'border-accent/60 bg-accent/15 text-accent',
  } as const
  return (
    <span className={cx('inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-semibold', styles[tone])}>
      {children}
    </span>
  )
}

export function SimulationTag() {
  return <Badge tone="warn">SIMULAÇÃO · dry_run</Badge>
}

export function Panel({
  title, subtitle, actions, children,
}: { title: string; subtitle?: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-2xl border border-edge bg-panel p-4 shadow-lg shadow-black/20">
      <header className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-base font-bold text-slate-100">{title}</h2>
          {subtitle ? <p className="text-xs text-muted">{subtitle}</p> : null}
        </div>
        {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
      </header>
      {children}
    </section>
  )
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="rounded-xl border border-dashed border-edge bg-panel-2/40 px-4 py-6 text-center">
      <p className="font-semibold text-slate-300">{title}</p>
      {hint ? <p className="mt-1 text-sm text-muted">{hint}</p> : null}
    </div>
  )
}

export function Spinner({ label = 'A carregar…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-sm text-muted" role="status">
      <svg className="h-4 w-4 animate-spin text-accent" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
        <path className="opacity-90" fill="currentColor" d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z" />
      </svg>
      {label}
    </div>
  )
}

const inputCls =
  'w-full rounded-lg border border-edge bg-ink px-3 py-2 text-sm text-slate-100 placeholder:text-muted/70 focus:border-accent focus:outline-none'

export function Field({
  label, htmlFor, children, hint,
}: { label: string; htmlFor?: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block text-xs font-semibold text-slate-300" htmlFor={htmlFor}>
      <span className="mb-1 block">{label}</span>
      {children}
      {hint ? <span className="mt-1 block font-normal text-muted">{hint}</span> : null}
    </label>
  )
}

export function TextInput(props: React.InputHTMLAttributes<HTMLInputElement>) {
  return <input {...props} className={cx(inputCls, props.className)} />
}

export function Select(props: React.SelectHTMLAttributes<HTMLSelectElement>) {
  return <select {...props} className={cx(inputCls, props.className)} />
}

export function TextArea(props: React.TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return <textarea {...props} className={cx(inputCls, 'min-h-20', props.className)} />
}

export function PrimaryButton(props: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      {...props}
      className={cx(
        'rounded-lg bg-accent px-4 py-2 text-sm font-bold text-ink transition hover:bg-sky-300 disabled:cursor-not-allowed disabled:opacity-40',
        props.className,
      )}
    />
  )
}

export function GhostButton(props: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      {...props}
      className={cx(
        'rounded-lg border border-edge bg-panel-2 px-3 py-1.5 text-sm font-semibold text-slate-200 transition hover:border-accent/60 disabled:cursor-not-allowed disabled:opacity-40',
        props.className,
      )}
    />
  )
}

export function DangerButton(props: React.ButtonHTMLAttributes<HTMLButtonElement>) {
  return (
    <button
      {...props}
      className={cx(
        'rounded-lg bg-danger px-4 py-2 text-sm font-bold text-white transition hover:bg-red-400 disabled:cursor-not-allowed disabled:opacity-40',
        props.className,
      )}
    />
  )
}
