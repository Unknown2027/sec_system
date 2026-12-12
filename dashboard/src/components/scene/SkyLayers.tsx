/**
 * SkyLayers — dois céus sobrepostos (SIMULAÇÃO pôr-do-sol / REAL noite
 * azul-ciano) com crossfade de ~1,4s ao alternar o modo. Brilho solar no
 * horizonte que "respira"; neblina e relâmpagos raríssimos opcionais
 * (config/fx.ts). Puramente decorativo (aria-hidden).
 */
import { useEffect, useRef, useState } from 'react'
import { FX } from '../../config/fx'
import { useReducedMotion } from '../../hooks/useReducedMotion'

export function SkyLayers({ mode }: { mode: 'real' | 'simulation' }) {
  const reduced = useReducedMotion()
  const [flash, setFlash] = useState(0)
  const timers = useRef<number[]>([])

  // Relâmpagos raríssimos no horizonte (desligável em fx.ts).
  useEffect(() => {
    if (!FX.lightning.enabled || reduced) return
    let alive = true
    const schedule = () => {
      const wait = FX.lightning.meanIntervalMs * (0.6 + Math.random() * 0.9)
      const t = window.setTimeout(() => {
        if (!alive) return
        setFlash(0.55)
        const t2 = window.setTimeout(() => alive && setFlash(0.12), 90)
        const t3 = window.setTimeout(() => {
          if (!alive) return
          setFlash(0)
          schedule()
        }, 260)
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

  const simOpacity = mode === 'simulation' ? 1 : 0
  const realOpacity = mode === 'real' ? 1 : 0
  const dur = reduced ? '10ms' : '1400ms'

  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 -z-10 overflow-hidden">
      {/* SIMULAÇÃO — pôr do sol surreal */}
      <div
        className="absolute inset-0"
        style={{
          opacity: simOpacity,
          transition: `opacity ${dur} ease`,
          background:
            'linear-gradient(to bottom, #0b051a 0%, #1a0b33 45%, #6b21a8 60%, #0a0416 60.2%, #0a0416 100%)',
        }}
      />
      {/* REAL — noite azul-ciano */}
      <div
        className="absolute inset-0"
        style={{
          opacity: realOpacity,
          transition: `opacity ${dur} ease`,
          background:
            'linear-gradient(to bottom, #02060f 0%, #0a2540 45%, #1596b0 60%, #041321 60.2%, #041321 100%)',
        }}
      />
      {/* Brilho solar que respira no horizonte (60%) */}
      <div
        className="absolute left-1/2 top-[60%] h-[34vmax] w-[70vmax] -translate-x-1/2 -translate-y-1/2 rounded-full"
        style={{
          background:
            mode === 'real'
              ? 'radial-gradient(ellipse at center, rgba(94,234,212,0.20) 0%, rgba(21,150,176,0.10) 45%, transparent 70%)'
              : 'radial-gradient(ellipse at center, rgba(255,178,122,0.34) 0%, rgba(255,138,92,0.16) 45%, transparent 70%)',
          animation: reduced ? undefined : 'dream-breathe 7s ease-in-out infinite',
          transition: `opacity ${dur} ease`,
        }}
      />
      <style>{`@keyframes dream-breathe { 0%,100% { transform: translate(-50%,-50%) scale(1); opacity:.85 } 50% { transform: translate(-50%,-50%) scale(1.08); opacity:1 } }`}</style>

      {/* Neblina opcional junto ao horizonte */}
      {FX.fog.enabled ? (
        <div
          className="absolute inset-x-0 top-[54%] h-[16%] opacity-60"
          style={{
            background:
              'linear-gradient(to bottom, transparent, rgba(255,240,220,0.10) 55%, transparent)',
            filter: 'blur(6px)',
          }}
        />
      ) : null}

      {/* Relâmpago */}
      <div
        className="absolute inset-0 bg-white"
        style={{ opacity: flash, transition: 'opacity 120ms linear' }}
      />
    </div>
  )
}
