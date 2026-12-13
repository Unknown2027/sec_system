import type { ReactNode } from 'react'
import { cx } from '../lib/format'

export function Banner({
  tone, children,
}: { tone: 'danger' | 'warn' | 'info' | 'ok'; children: ReactNode }) {
  const styles = {
    danger: 'border-[#ff5d73]/60 bg-[#ff5d73]/12 text-[#ffb3c1]',
    warn: 'border-amber-300/55 bg-amber-400/12 text-amber-100',
    info: 'border-[var(--fcf-line)] bg-white/[0.05] text-[var(--fcf-ink)]',
    ok: 'border-cyan-300/55 bg-cyan-400/12 text-cyan-100',
  } as const
  return (
    <div role="status" className={cx('rounded-2xl border px-3.5 py-2.5 text-sm', styles[tone])}>
      {children}
    </div>
  )
}

export function Badge({
  tone = 'neutral', children,
}: { tone?: 'neutral' | 'danger' | 'warn' | 'ok' | 'accent'; children: ReactNode }) {
  const styles = {
    neutral: 'border-white/15 bg-white/[0.06] text-[var(--fcf-mut)]',
    danger: 'border-[#ff5d73]/55 bg-[#ff5d73]/15 text-[#ffb3c1]',
    warn: 'border-amber-300/50 bg-amber-400/15 text-amber-200',
    ok: 'border-cyan-300/50 bg-cyan-400/12 text-cyan-200',
    accent: 'border-[var(--fcf-line)] bg-[var(--fcf-ac)]/15 text-[var(--fcf-ac)]',
  } as const
  return (
    <span className={cx('inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-bold', styles[tone])}>
      {children}
    </span>
  )
}

export function SimulationTag() {
  return <Badge tone="warn">SIMULAÇÃO · dry_run</Badge>
}

export function Panel({
  title, subtitle, actions, children, className,
}: { title: string; subtitle?: string; actions?: ReactNode; children: ReactNode; className?: string }) {
  return (
    <section className={cx('flex flex-col rounded-[18px] border border-white/10 bg-white/[0.04] p-3.5', className)}>
      <header className="mb-2.5 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 className="text-[15px] font-bold leading-snug text-[var(--fcf-ink)]">{title}</h2>
          {subtitle ? <p className="text-[11.5px] leading-snug text-[var(--fcf-mut)]">{subtitle}</p> : null}
        </div>
        {actions ? <div className="flex items-center gap-2 shrink-0">{actions}</div> : null}
      </header>
      {children}
    </section>
  )
}

export function EmptyState({ title, hint }: { title: string; hint?: string }) {
  return (
    <div className="fcf-empty">
      <b>{title}</b>
      {hint ? <span>{hint}</span> : null}
    </div>
  )
}

export function Spinner({ label = 'A carregar…' }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 text-sm text-[var(--fcf-mut)]" role="status">
      <svg className="h-4 w-4 animate-spin text-[var(--fcf-ac)]" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
        <path className="opacity-90" fill="currentColor" d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z" />
      </svg>
      {label}
    </div>
  )
}

const inputCls =
  'w-full rounded-xl border border-white/20 bg-black/35 px-3 py-2 text-sm text-[var(--fcf-ink)] placeholder:text-[var(--fcf-mut)]/60 focus:border-[var(--fcf-ac)] focus:outline-none'

export function Field({
  label, htmlFor, children, hint,
}: { label: string; htmlFor?: string; children: ReactNode; hint?: string }) {
  return (
    <label className="block text-xs font-semibold text-slate-200" htmlFor={htmlFor}>
      <span className="mb-1 block">{label}</span>
      {children}
      {hint ? <span className="mt-1 block font-normal text-[var(--fcf-mut)]">{hint}</span> : null}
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
        'fcf-btn fcf-btn--primary transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40',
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
        'fcf-btn fcf-btn--ghost transition hover:border-white/60 disabled:cursor-not-allowed disabled:opacity-40',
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
        'fcf-btn border-0 bg-[#ff5d73] text-white transition hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40',
        props.className,
      )}
    />
  )
}
