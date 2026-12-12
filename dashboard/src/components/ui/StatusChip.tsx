/** Chip de estado da API (ponto a pulsar) — reutiliza o contrato do header atual. */
import { cx } from '../../lib/format'

export type ApiHealth = 'online' | 'offline' | 'unknown'

export function StatusChip({ health }: { health: boolean | null }) {
  const state: ApiHealth = health === null ? 'unknown' : health ? 'online' : 'offline'
  const label = state === 'online' ? 'API online' : state === 'offline' ? 'API offline' : 'API a verificar…'
  return (
    <span
      className={cx(
        'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-bold backdrop-blur',
        state === 'online'
          ? 'border-teal-300/50 bg-teal-400/10 text-teal-100'
          : state === 'offline'
            ? 'border-rose-300/60 bg-rose-400/15 text-rose-100'
            : 'border-white/25 bg-white/5 text-slate-200',
      )}
      title="GET /healthz do Control Plane"
      role="status"
    >
      <span className="dream-pulse-dot h-2 w-2 rounded-full bg-current" aria-hidden="true" />
      {label}
    </span>
  )
}
