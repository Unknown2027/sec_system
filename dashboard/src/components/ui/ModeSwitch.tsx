/** Alternador REAL/SIMULAÇÃO — mantém a ligação real a setMode do SessionContext. */
import { cx } from '../../lib/format'
import type { DataMode } from '../../session/sessionContext'

export function ModeSwitch({
  mode,
  onMode,
}: {
  mode: DataMode
  onMode: (m: DataMode) => void
}) {
  return (
    <div
      className="flex overflow-hidden rounded-full border border-white/25 bg-black/30 backdrop-blur"
      role="group"
      aria-label="Modo de dados"
    >
      <button
        type="button"
        onClick={() => onMode('real')}
        aria-pressed={mode === 'real'}
        className={cx(
          'dream-focus px-3 py-1.5 text-xs font-bold transition',
          mode === 'real' ? 'bg-teal-300 text-[#041321]' : 'text-slate-200 hover:text-white',
        )}
      >
        REAL
      </button>
      <button
        type="button"
        onClick={() => onMode('simulation')}
        aria-pressed={mode === 'simulation'}
        className={cx(
          'dream-focus px-3 py-1.5 text-xs font-bold transition',
          mode === 'simulation' ? 'bg-amber-300 text-[#12062b]' : 'text-slate-200 hover:text-white',
        )}
      >
        SIMULAÇÃO
      </button>
    </div>
  )
}
