/**
 * SkyLayers — cenário Sentinela: dois céus sobrepostos (.fcf-sky--sim e
 * .fcf-sky--real) com crossfade suave de 1,4s + brilho solar (.fcf-sun) no
 * horizonte (64vh) e relâmpagos raros opcionais. Puramente decorativo.
 */
import { useEffect, useRef, useState } from 'react'
import { FX } from '../../config/fx'
import { useReducedMotion } from '../../hooks/useReducedMotion'

export function SkyLayers({ mode }: { mode: 'real' | 'simulation' }) {
  const reduced = useReducedMotion()
  const [flash, setFlash] = useState(0)
  const timers = useRef<number[]>([])

  useEffect(() => {
    if (!FX.lightning.enabled || reduced) return
    let alive = true
    const schedule = () => {
      const wait = FX.lightning.meanIntervalMs * (0.6 + Math.random() * 0.9)
      const t = window.setTimeout(() => {
        if (!alive) return
        setFlash(0.35)
        const t2 = window.setTimeout(() => alive && setFlash(0.08), 80)
        const t3 = window.setTimeout(() => {
          if (!alive) return
          setFlash(0)
          schedule()
        }, 220)
        timers.current.push(t2, t3)
      }, wait)
      timers.current.push(t)
    }
    schedule()
    return () => {
      alive = false
      for (const t of timers.current) window.clearTimeout(t)
      timers.current = []
    }
  }, [reduced])

  return (
    <div aria-hidden="true" data-mode-layer={mode}>
      <div className="fcf-sky fcf-sky--sim" />
      <div className="fcf-sky fcf-sky--real" />
      <div className="fcf-sun" />
      <div
        className="pointer-events-none fixed inset-0 z-0 bg-white"
        style={{ opacity: flash, transition: 'opacity 120ms linear' }}
      />
    </div>
  )
}
