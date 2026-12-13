/**
 * LivingEye — olho vivo "Sentinela" dentro da cápsula .fcf-cap (SVG 600×260).
 * Segue cursor/toque, pisca (3–7s, duplo 25%), adormece com idle,
 * muda a íris por modo/humor e emite anéis de voz ao ouvir/falar.
 */
import { useEffect, useRef, useState } from 'react'
import { FX } from '../../config/fx'
import type { PointerState } from '../../hooks/usePointer'
import { useVoiceUi } from '../../features/voice-ui/voiceUiStore'
import { useIdle } from '../../hooks/useIdle'
import { useReducedMotion } from '../../hooks/useReducedMotion'
import type { SystemMood } from '../../hooks/useSystemMood'

const IRIS_SIM: [string, string, string] = ['#818cf8', '#5b21b6', '#1e0b4b']
const IRIS_REAL: [string, string, string] = ['#5eead4', '#0ea5e9', '#082f49']
const IRIS_MOOD: Record<SystemMood, [string, string, string]> = {
  normal: IRIS_SIM,
  loading: ['#a5f3fc', '#22d3ee', '#0e3a6b'],
  error: ['#ff5d73', '#b0124a', '#3a0620'],
  'v-listen': ['#a5f3fc', '#06b6d4', '#083344'],
  'v-proc': ['#e9d5ff', '#8b5cf6', '#2e1065'],
  'v-speak': ['#fde68a', '#f59e0b', '#78350f'],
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
const IRIS_R = 66
const lerp = (a: number, b: number, t: number) => a + (b - a) * t

export function LivingEye({ mood, mode, pointerRef, eyeRef, blinkSignal = 0, className }: LivingEyeProps) {
  const voice = useVoiceUi()
  const idle = useIdle(FX.eye.sleepAfterS)
  const reduced = useReducedMotion()
  const [blink, setBlink] = useState(0)
  const [gaze, setGaze] = useState({ x: 0, y: 0 })
  const [pupilScale, setPupilScale] = useState(1)
  const [ringPhase, setRingPhase] = useState(0)
  const moodRef = useRef(mood)
  const reducedRef = useRef(reduced)
  const effectiveVoiceState = voice.briefingActive ? 'speak' : voice.state
  const effectiveAmp = voice.briefingActive ? voice.briefingAmplitude : voice.amplitude
  const voiceRef = useRef({ state: effectiveVoiceState, amp: effectiveAmp })
  useEffect(() => {
    moodRef.current = mood
    reducedRef.current = reduced
    voiceRef.current = { state: effectiveVoiceState, amp: effectiveAmp }
  }, [mood, reduced, effectiveVoiceState, effectiveAmp])

  const iris =
    mood === 'normal'
      ? mode === 'real'
        ? IRIS_REAL
        : IRIS_SIM
      : (IRIS_MOOD[mood] ?? IRIS_SIM)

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
      const { state: vState, amp: vAmp } = voiceRef.current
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
      if (m === 'v-listen') target *= 1.32 + vAmp * 0.38
      if (m === 'loading' || m === 'v-proc' || m === 'v-speak') target *= 1 + Math.sin(now / 240) * 0.12
      if (vState === 'speak') target *= 1 + vAmp * 0.38
      setPupilScale((s) => {
        const nv = lerp(s, target, 0.12)
        return Math.abs(nv - s) < 0.002 ? s : nv
      })
      if (vState === 'listen' || vState === 'speak') {
        setRingPhase((ph) => (ph + dt * (0.001 + vAmp * 0.0014)) % 1)
      }
    }
    raf = window.requestAnimationFrame(loop)
    return () => window.cancelAnimationFrame(raf)
  }, [pointerRef])

  const onClick = () => {
    setBlink(1)
    window.setTimeout(() => setBlink(0), FX.eye.blinkMs / 2)
  }

  const openGap = idle ? FX.eye.sleepyOpen : 1 - blink
  const lidTop = (1 - openGap) * 124
  const lidBottom = 260 - (1 - openGap) * 124
  const irisCX = CX + gaze.x
  const irisCY = CY + gaze.y
  const pupilR = 26 * pupilScale
  const spinSpeed = mood === 'loading' || mood === 'v-proc' ? '2.4s' : '16s'
  const rays = Array.from({ length: 32 }, (_, i) => {
    const a = (i / 32) * Math.PI * 2
    return {
      x1: Math.cos(a) * 28,
      y1: Math.sin(a) * 28,
      x2: Math.cos(a) * (IRIS_R - 3),
      y2: Math.sin(a) * (IRIS_R - 3),
    }
  })

  return (
    <div
      ref={eyeRef}
      className={className ? `fcf-cap ${className}` : 'fcf-cap'}
    >
      <button
        type="button"
        onClick={onClick}
        aria-label="Olho Onírico — clica para piscar"
        className="fcf-eye"
        style={{ background: 'transparent', border: 0, padding: 0 }}
      >
        <svg viewBox="0 0 600 260" className="block h-auto w-full" role="img" aria-label="Olho surreal que segue o cursor">
          <defs>
            <radialGradient id="sentinela-sclera" cx="46%" cy="42%" r="68%">
              <stop offset="0%" stopColor="#ffffff" />
              <stop offset="65%" stopColor="#f5ecff" />
              <stop offset="100%" stopColor="#e2d1ff" />
            </radialGradient>
            <radialGradient id="sentinela-iris" cx="44%" cy="40%" r="70%">
              <stop offset="0%" stopColor={iris[0]} />
              <stop offset="52%" stopColor={iris[1]} />
              <stop offset="100%" stopColor={iris[2]} />
            </radialGradient>
            <clipPath id="sentinela-eye-clip">
              <path d="M24,130 Q300,-34 576,130 Q300,294 24,130 Z" />
            </clipPath>
          </defs>

          {(effectiveVoiceState === 'listen' || effectiveVoiceState === 'speak') && (
            <>
              <ellipse
                cx={CX}
                cy={CY}
                rx={245 + effectiveAmp * 34}
                ry={102 + effectiveAmp * 16}
                fill={effectiveVoiceState === 'speak' ? 'rgba(251,191,36,0.16)' : 'rgba(34,211,238,0.16)'}
                opacity={0.45 + effectiveAmp * 0.55}
              />
              {[0, 1, 2, 3].map((i) => {
                const phase = (ringPhase + i / 4) % 1
                const expand = effectiveVoiceState === 'speak'
                const rx = expand ? 168 + phase * 130 : 296 - phase * 126
                const ry = expand ? 72 + phase * 56 : 128 - phase * 56
                const op = (expand ? 1 - phase : Math.sin(phase * Math.PI)) * (0.34 + effectiveAmp * 0.62)
                const stroke = expand
                  ? (i % 2 === 0 ? '#fbbf24' : '#fde68a')
                  : (i % 2 === 0 ? '#22d3ee' : '#a5f3fc')
                return (
                  <ellipse
                    key={i}
                    cx={CX}
                    cy={CY}
                    rx={rx}
                    ry={ry}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={1.6 + effectiveAmp * 2.2}
                    strokeDasharray={!expand && i % 2 === 1 ? '10 8' : undefined}
                    opacity={op}
                  />
                )
              })}
            </>
          )}

          <path d="M24,130 Q300,-34 576,130 Q300,294 24,130 Z" fill="url(#sentinela-sclera)" />
          <g clipPath="url(#sentinela-eye-clip)">
            <g transform={`translate(${irisCX} ${irisCY})`}>
              <circle r={IRIS_R} fill="url(#sentinela-iris)" />
              <g style={{ transformOrigin: '0 0', animation: reduced ? undefined : `dream-spin ${spinSpeed} linear infinite` }}>
                {rays.map((r, i) => (
                  <line
                    key={i}
                    x1={r.x1}
                    y1={r.y1}
                    x2={r.x2}
                    y2={r.y2}
                    stroke={i % 2 === 0 ? 'rgba(255,255,255,0.34)' : 'rgba(196,181,253,0.22)'}
                    strokeWidth={1.6}
                  />
                ))}
              </g>
              <circle r={IRIS_R} fill="none" stroke="rgba(17,7,44,0.65)" strokeWidth={3} />
              <circle r={pupilR} fill="#05020d" />
              <circle cx={-pupilR * 0.36} cy={-pupilR * 0.38} r={pupilR * 0.28} fill="#ffffff" opacity={0.95} />
            </g>
            <path d={`M0,0 L600,0 L600,${lidTop} Q300,${lidTop + 40} 0,${lidTop} Z`} fill="#0e0822" opacity={0.98} />
            <path d={`M0,260 L600,260 L600,${lidBottom} Q300,${lidBottom - 40} 0,${lidBottom} Z`} fill="#0e0822" opacity={0.98} />
          </g>
          <path d="M24,130 Q300,-34 576,130 Q300,294 24,130 Z" fill="none" stroke="rgba(22,12,48,0.85)" strokeWidth={3} />
        </svg>
      </button>
      <style>{`@keyframes dream-spin { to { transform: rotate(360deg); } }`}</style>
    </div>
  )
}
