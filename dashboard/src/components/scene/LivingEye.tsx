/**
 * LivingEye — o olho gigante vivo do "Olho Onírico" (SVG 600×260).
 * Segue cursor/toque, pisca (3–7s, duplo 25%), adormece com idle,
 * muda de cor por humor e ganha anéis convergentes/expansivos por voz.
 */
import { useEffect, useRef, useState } from 'react'
import { FX } from '../../config/fx'
import type { PointerState } from '../../hooks/usePointer'
import { useVoiceUi } from '../../features/voice-ui/voiceUiStore'
import { useIdle } from '../../hooks/useIdle'
import { useReducedMotion } from '../../hooks/useReducedMotion'
import type { SystemMood } from '../../hooks/useSystemMood'

const IRIS: Record<SystemMood, [string, string, string]> = {
  normal: ['#5b21b6', '#7c3aed', '#1e1b4b'],
  loading: ['#a5f3fc', '#22d3ee', '#0e3a6b'],
  error: ['#ff5d73', '#b0124a', '#3a0620'],
  'v-listen': ['#a5f3fc', '#06b6d4', '#083344'],
  'v-proc': ['#e9d5ff', '#8b5cf6', '#2e1065'],
  'v-speak': ['#fde68a', '#f59e0b', '#78350f'],
}
const REAL_IRIS: [string, string, string] = ['#7c3aed', '#5b21b6', '#1e1b4b']
const MOOD_GLOW: Record<SystemMood, string> = {
  normal: 'rgba(124,58,237,0.5)',
  loading: 'rgba(34,211,238,0.5)',
  error: 'rgba(255,93,115,0.6)',
  'v-listen': 'rgba(6,182,212,0.5)',
  'v-proc': 'rgba(139,92,246,0.5)',
  'v-speak': 'rgba(245,158,11,0.5)',
}

export interface LivingEyeProps {
  mood: SystemMood
  mode: 'real' | 'simulation'
  pointerRef: React.RefObject<PointerState>
  eyeRef?: React.RefObject<HTMLDivElement | null>
  blinkSignal?: number
  className?: string
}

const CX = 300
const CY = 130
const IRIS_R = 62
const lerp = (a: number, b: number, t: number) => a + (b - a) * t

export function LivingEye({ mood, pointerRef, eyeRef, blinkSignal = 0, className }: LivingEyeProps) {
  const voice = useVoiceUi()
  const idle = useIdle(FX.eye.sleepAfterS)
  const reduced = useReducedMotion()
  const rootRef = useRef<HTMLDivElement | null>(null)
  const [blink, setBlink] = useState(0)
  const [gaze, setGaze] = useState({ x: 0, y: 0 })
  const [pupilScale, setPupilScale] = useState(1)
  const [ringPhase, setRingPhase] = useState(0)
  const moodRef = useRef(mood)
  moodRef.current = mood
  const reducedRef = useRef(reduced)
  reducedRef.current = reduced

  const iris = mood === 'normal' ? REAL_IRIS : (IRIS[mood] ?? IRIS.normal)
  const glow = MOOD_GLOW[mood] ?? MOOD_GLOW.normal

  // Piscar espontâneo (3–7 s; 25% duplo).
  useEffect(() => {
    if (reduced) return
    let alive = true
    const timers: number[] = []
    const later = (fn: () => void, ms: number) => {
      timers.push(window.setTimeout(fn, ms))
    }
    const schedule = () => {
      if (!alive) return
      const wait = FX.eye.blinkMinMs + Math.random() * (FX.eye.blinkMaxMs - FX.eye.blinkMinMs)
      later(() => {
        if (!alive) return
        setBlink(1)
        later(() => {
          if (!alive) return
          setBlink(0)
          if (Math.random() < FX.eye.doubleBlinkChance) {
            later(() => {
              if (!alive) return
              setBlink(1)
              later(() => {
                if (!alive) return
                setBlink(0)
              }, 110)
            }, 180)
          }
          schedule()
        }, FX.eye.blinkMs / 2)
      }, wait)
    }
    schedule()
    return () => {
      alive = false
      for (const t of timers) window.clearTimeout(t)
    }
  }, [reduced])

  // Pisca ao mudar de humor/sinal externo.
  const prevMood = useRef(mood)
  const prevSignal = useRef(blinkSignal)
  useEffect(() => {
    if (prevMood.current !== mood || prevSignal.current !== blinkSignal) {
      prevMood.current = mood
      prevSignal.current = blinkSignal
      setBlink(1)
      const t = window.setTimeout(() => setBlink(0), FX.eye.blinkMs / 2)
      return () => window.clearTimeout(t)
    }
  }, [mood, blinkSignal])

  // Seguir cursor + dilatação + anéis (rAF local).
  useEffect(() => {
    let raf = 0
    let lastT = performance.now()
    const loop = (now: number) => {
      raf = window.requestAnimationFrame(loop)
      const dt = Math.min(50, now - lastT)
      lastT = now
      const p = pointerRef.current
      const m = moodRef.current
      const vState = voice.state
      const voiceDown = vState === 'listen' ? 0.85 : vState === 'speak' ? 0.35 : 0
      const tx = p.nx * FX.eye.gazeMaxX * (1 - voiceDown * 0.4)
      const ty = Math.max(p.ny * FX.eye.gazeMaxY, voiceDown * FX.eye.gazeMaxY * 0.9)
      setGaze((g) => {
        const ease = Math.min(1, (reducedRef.current ? 0.2 : FX.eye.gazeEase) * (dt / 16.7))
        const nx2 = lerp(g.x, tx, ease)
        const ny2 = lerp(g.y, ty, ease)
        if (Math.abs(nx2 - g.x) < 0.05 && Math.abs(ny2 - g.y) < 0.05) return g
        return { x: nx2, y: ny2 }
      })
      const prox = Math.max(0, 1 - (p.distToEye ?? 1))
      let target = FX.eye.pupilMin + prox * (FX.eye.pupilMax - FX.eye.pupilMin)
      if (m === 'error') target *= 0.62
      if (m === 'v-listen') target *= 1.4
      if (m === 'loading' || m === 'v-proc' || m === 'v-speak') target *= 1 + Math.sin(now / 260) * 0.12
      if (vState === 'speak') target *= 1 + voice.amplitude * 0.35
      setPupilScale((s) => {
        const nv = lerp(s, target, 0.12)
        return Math.abs(nv - s) < 0.002 ? s : nv
      })
      if (vState === 'listen' || vState === 'speak') {
        setRingPhase((ph) => (ph + dt * 0.0012) % 1)
      }
    }
    raf = window.requestAnimationFrame(loop)
    return () => window.cancelAnimationFrame(raf)
  }, [pointerRef, voice.state, voice.amplitude])

  const onClick = () => {
    setBlink(1)
    window.setTimeout(() => setBlink(0), FX.eye.blinkMs / 2)
  }

  const openGap = idle ? FX.eye.sleepyOpen : 1 - blink
  const lidTop = (1 - openGap) * 120
  const lidBottom = 260 - (1 - openGap) * 120
  const irisCX = CX + gaze.x
  const irisCY = CY + gaze.y
  const pupilR = 26 * pupilScale
  const tremble = mood === 'error' && !reduced ? Math.sin(performance.now() / 60) * 1.2 : 0
  const spinSpeed = mood === 'loading' || mood === 'v-proc' ? '2.4s' : '14s'
  const rays = Array.from({ length: 24 }, (_, i) => {
    const a = (i / 24) * Math.PI * 2
    return {
      x1: Math.cos(a) * 30,
      y1: Math.sin(a) * 30,
      x2: Math.cos(a) * (IRIS_R - 4),
      y2: Math.sin(a) * (IRIS_R - 4),
    }
  })

  return (
    <div
      ref={(el) => {
        rootRef.current = el
        if (eyeRef) (eyeRef as React.MutableRefObject<HTMLDivElement | null>).current = el
      }}
      className={className}
      style={{ transform: `translate(${tremble}px, 0)` }}
    >
      <button
        type="button"
        onClick={onClick}
        aria-label="Olho Onírico — clica para piscar"
        className="block w-full cursor-pointer"
        style={{ background: 'transparent', border: 0, padding: 0 }}
      >
        <svg viewBox="0 0 600 260" className="h-auto w-full" role="img" aria-label="Olho surreal que segue o cursor">
          <defs>
            <radialGradient id="dream-sclera" cx="50%" cy="45%" r="65%">
              <stop offset="0%" stopColor="#fffaf2" />
              <stop offset="55%" stopColor="#f6ead6" />
              <stop offset="100%" stopColor="#e8d5bd" />
            </radialGradient>
            <radialGradient id="dream-iris" cx="42%" cy="38%" r="72%">
              <stop offset="0%" stopColor={iris[0]} />
              <stop offset="52%" stopColor={iris[1]} />
              <stop offset="100%" stopColor={iris[2]} />
            </radialGradient>
            <filter id="dream-eye-glow" x="-20%" y="-40%" width="140%" height="180%">
              <feDropShadow dx="0" dy="0" stdDeviation="16" floodColor={glow} floodOpacity="0.85" />
            </filter>
            <clipPath id="dream-eye-clip">
              <path d="M20,130 Q300,-40 580,130 Q300,300 20,130 Z" />
            </clipPath>
          </defs>

          {/* Anéis de voz: convergem ao ouvir, expandem ao falar */}
          {(voice.state === 'listen' || voice.state === 'speak') &&
            [0, 1, 2].map((i) => {
              const phase = (ringPhase + i / 3) % 1
              const expand = voice.state === 'speak'
              const rx = expand ? 170 + phase * 130 : 300 - phase * 130
              const ry = expand ? 74 + phase * 56 : 130 - phase * 56
              const op = (1 - phase) * (0.25 + voice.amplitude * 0.6)
              const stroke = mood === 'v-speak' ? '#f59e0b' : '#06b6d4'
              return (
                <ellipse key={i} cx={CX} cy={CY} rx={rx} ry={ry} fill="none" stroke={stroke} strokeWidth={2} opacity={op} />
              )
            })}

          {/* Halo oval fino ao redor do olho (estética da referência) */}

          <ellipse cx={CX} cy={CY} rx={310} ry={145} fill="none" stroke="rgba(255,255,255,0.08)" strokeWidth={1} />

          <g filter="url(#dream-eye-glow)">
            <path d="M20,130 Q300,-40 580,130 Q300,300 20,130 Z" fill="url(#dream-sclera)" />
            <g clipPath="url(#dream-eye-clip)">
              <g transform={`translate(${irisCX} ${irisCY})`}>
                <circle r={IRIS_R} fill="url(#dream-iris)" />
                <g style={{ transformOrigin: '0 0', animation: reduced ? undefined : `dream-spin ${spinSpeed} linear infinite` }}>
                  {rays.map((r, i) => (
                    <line key={i} x1={r.x1} y1={r.y1} x2={r.x2} y2={r.y2} stroke="rgba(255,255,255,0.28)" strokeWidth={2} />
                  ))}
                </g>
                <circle r={IRIS_R} fill="none" stroke="rgba(0,0,0,0.35)" strokeWidth={2} />
                <circle r={pupilR} fill="#07040f" />
                <circle cx={-pupilR * 0.35} cy={-pupilR * 0.4} r={pupilR * 0.28} fill="#ffffff" opacity={0.92} />
              </g>
              {/* Pálpebras humanas — transição suave na descida/subida */}
              <path d={`M0,0 L600,0 L600,${lidTop} Q300,${lidTop + 42} 0,${lidTop} Z`} fill="#12062b" opacity={0.96} style={{ transition: 'd 280ms cubic-bezier(0.34,1.56,0.64,1)' }} />
              <path d={`M0,260 L600,260 L600,${lidBottom} Q300,${lidBottom - 42} 0,${lidBottom} Z`} fill="#12062b" opacity={0.96} style={{ transition: 'd 280ms cubic-bezier(0.34,1.56,0.64,1)' }} />
            </g>
            <path d="M20,130 Q300,-40 580,130 Q300,300 20,130 Z" fill="none" stroke="#1b0a45" strokeWidth={3} opacity={0.7} />
          </g>
        </svg>
      </button>
      <style>{`@keyframes dream-spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  )
}

