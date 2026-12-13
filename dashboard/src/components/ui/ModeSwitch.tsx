/** Alternador REAL/SIMULAÇÃO (.fcf-seg) — mantém ligação real a setMode do SessionContext. */
import type { DataMode } from '../../session/sessionContext'

export function ModeSwitch({
  mode,
  onMode,
}: {
  mode: DataMode
  onMode: (m: DataMode) => void
}) {
  return (
    <div className="fcf-seg" role="group" aria-label="Modo de dados">
      <button
        type="button"
        onClick={() => onMode('real')}
        aria-pressed={mode === 'real'}
      >
        REAL
      </button>
      <button
        type="button"
        onClick={() => onMode('simulation')}
        aria-pressed={mode === 'simulation'}
      >
        SIMULAÇÃO
      </button>
    </div>
  )
}
