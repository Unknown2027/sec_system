/**
 * WaveFloor — chão em perspetiva de ondas/frequências (canvas 2D).
 *
 * ~30 linhas (y = horizonte + altura·u²), cada uma preenchida com a cor do
 * chão; sinusoides sobrepostas a deslizar para o utilizador. O rato cria
 * ripples (máx. 8, com decaimento); o clique lança um pulso forte.
 * Estrelas no mesmo canvas. Equalizador de 72 barras (voz) no horizonte.
 *
 * Desempenho: DPR máx. FX.floor.maxDpr, pausa com document.hidden,
 * modo "leve" automático (FPS baixo sustentado) e cleanup no unmount.
 * Fallback gracioso: sem canvas 2D, mostra um fundo CSS simples.
 */
import { useEffect, useRef, useState } from 'react'
import { FX, MOOD_COLORS } from '../../config/fx'
import type { PointerState } from '../../hooks/usePointer'
import { useVoiceUi } from '../../features/voice-ui/voiceUiStore'
import { useScene } from '../../hooks/sceneStore'
import { useReducedMotion } from '../../hooks/useReducedMotion'
import type { SystemMood } from '../../hooks/useSystemMood'

export interface WaveFloorProps {
  mood: SystemMood
  mode: 'real' | 'simulation'
  pointerRef?: React.RefObject<PointerState>
  className?: string
}

interface Ripple {
  x: number
  y: number
  born: number
  radius: number
  strength: number
}

interface Star {
  x: number
  y: number
  r: number
  phase: number
  speed: number
}

function hexToRgb(hex: string): [number, number, number] {
  const h = hex.replace('#', '')
  const n = Number.parseInt(h.length === 3 ? h.split('').map((c) => c + c).join('') : h, 16)
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255]
}

function lerpRgb(a: [number, number, number], b: [number, number, number], t: number): [number, number, number] {
  return [Math.round(a[0] + (b[0] - a[0]) * t), Math.round(a[1] + (b[1] - a[1]) * t), Math.round(a[2] + (b[2] - a[2]) * t)]
}

const FLOOR_SIM: [number, number, number] = [18, 6, 43] // #12062b
const FLOOR_REAL: [number, number, number] = [4, 19, 33] // #041321
const LINE_SIM: [number, number, number] = [255, 170, 130]
const LINE_REAL: [number, number, number] = [94, 234, 212]

export function WaveFloor({ mood, mode, className }: WaveFloorProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const voice = useVoiceUi()
  const scene = useScene()
  const reduced = useReducedMotion()
  const [noCanvas, setNoCanvas] = useState(false)
  const moodRef = useRef(mood)
  moodRef.current = mood
  const modeRef = useRef(mode)
  modeRef.current = mode
  const reducedRef = useRef(reduced)
  reducedRef.current = reduced
  const voiceRef = useRef(voice)
  voiceRef.current = voice
  const lightRef = useRef(false)
  const smoothColorRef = useRef<[number, number, number]>(
    mode === 'real' ? LINE_REAL : LINE_SIM,
  )
  const prevPulse = useRef(scene.incidentPulse)

  useEffect(() => {
    if (scene.incidentPulse > prevPulse.current) {
      prevPulse.current = scene.incidentPulse
      const canvas = canvasRef.current
      if (canvas) {
        const rect = canvas.getBoundingClientRect()
        const evt = new CustomEvent('dream-pulse', {
          detail: { x: rect.left + rect.width * (0.3 + Math.random() * 0.4), y: rect.top + rect.height * 0.75 },
        })
        window.dispatchEvent(evt)
      }
    }
  }, [scene.incidentPulse])

  useEffect(() => {
    const canvas = canvasRef.current
    if (!canvas) return
    const ctx = canvas.getContext('2d')
    if (!ctx) {
      setNoCanvas(true)
      return
    }

    let raf = 0
    let lastT = performance.now()
    let fpsAcc = 0
    let fpsFrames = 0
    let fpsSince = performance.now()
    let lowSince: number | null = null
    let W = 0
    let H = 0
    let stars: Star[] = []
    let dust: Array<{ x: number; y: number; r: number; vy: number; vx: number; a: number }> = []
    const ripples: Ripple[] = []

    const resize = () => {
      const rect = canvas.getBoundingClientRect()
      const dpr = Math.min(FX.floor.maxDpr, window.devicePixelRatio || 1)
      W = Math.max(1, rect.width)
      H = Math.max(1, rect.height)
      canvas.width = Math.round(W * dpr)
      canvas.height = Math.round(H * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const starCount = lightRef.current ? 40 : 90
      stars = Array.from({ length: starCount }, () => ({
        x: Math.random() * W,
        y: Math.random() * H * FX.floor.horizonRatio * 0.9,
        r: 0.6 + Math.random() * 1.6,
        phase: Math.random() * Math.PI * 2,
        speed: 0.4 + Math.random() * 1.4,
      }))
      if (FX.particles.enabled) {
        const n = lightRef.current ? FX.particles.countLight : FX.particles.count
        dust = Array.from({ length: n }, () => ({
          x: Math.random() * W,
          y: Math.random() * H,
          r: 0.8 + Math.random() * 2.2,
          vy: -(0.08 + Math.random() * 0.3),
          vx: (Math.random() - 0.5) * 0.15,
          a: 0.08 + Math.random() * 0.3,
        }))
      }
    }
    resize()
    const ro = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(resize) : null
    ro?.observe(canvas)
    window.addEventListener('resize', resize)

    const addRipple = (clientX: number, clientY: number, radius: number, strength: number) => {
      const rect = canvas.getBoundingClientRect()
      const x = clientX - rect.left
      const y = clientY - rect.top
      if (y < H * FX.floor.horizonRatio * 0.9) return
      ripples.push({ x, y, born: performance.now(), radius, strength })
      while (ripples.length > FX.floor.maxRipples) ripples.shift()
    }

    const onMove = (e: PointerEvent) => {
      if (reducedRef.current) return
      addRipple(e.clientX, e.clientY, FX.floor.rippleRadius, 0.5)
    }
    const onDown = (e: PointerEvent) => {
      addRipple(e.clientX, e.clientY, FX.floor.pulseRadius, 1)
    }
    const onPulse = (e: Event) => {
      const d = (e as CustomEvent<{ x: number; y: number }>).detail
      if (d) addRipple(d.x, d.y, FX.floor.pulseRadius * 0.8, 0.9)
    }
    window.addEventListener('pointermove', onMove, { passive: true })
    window.addEventListener('pointerdown', onDown, { passive: true })
    window.addEventListener('dream-pulse', onPulse)

    const onVis = () => {
      if (document.hidden) {
        window.cancelAnimationFrame(raf)
        raf = 0
      } else if (!raf) {
        lastT = performance.now()
        raf = window.requestAnimationFrame(frame)
      }
    }
    document.addEventListener('visibilitychange', onVis)

    const frame = (now: number) => {
      raf = window.requestAnimationFrame(frame)
      const dt = Math.min(100, now - lastT)
      lastT = now
      // FPS → modo leve sustentado
      fpsAcc += 1000 / Math.max(1, dt)
      fpsFrames++
      if (now - fpsSince >= 1000) {
        const fps = Math.round(fpsAcc / Math.max(1, fpsFrames))
        fpsAcc = 0
        fpsFrames = 0
        fpsSince = now
        if (fps < FX.perf.fpsThreshold) {
          if (lowSince === null) lowSince = now
          if (now - lowSince >= FX.perf.sustainMs && !lightRef.current) {
            lightRef.current = true
            resize()
            window.dispatchEvent(new CustomEvent('dream-lightmode', { detail: { fps } }))
          }
        } else {
          lowSince = null
        }
      }
      draw(now, dt)
    }

    const draw = (now: number, dt: number) => {
      const m = moodRef.current
      const md = modeRef.current
      const red = reducedRef.current
      const v = voiceRef.current
      const horizon = H * FX.floor.horizonRatio
      const floorH = Math.max(1, H - horizon)

      // Cor suave do humor (interpolação)
      const baseLine: [number, number, number] = md === 'real' ? LINE_REAL : LINE_SIM
      const moodHex = MOOD_COLORS[m as keyof typeof MOOD_COLORS] ?? MOOD_COLORS.normal
      const moodRgb = hexToRgb(moodHex)
      const target: [number, number, number] =
        m === 'normal' ? baseLine : moodRgb
      const sm = smoothColorRef.current
      const k = 1 - Math.pow(0.02, dt / 1000)
      smoothColorRef.current = lerpRgb(sm, target, Math.min(1, k))
      const sc = smoothColorRef.current

      // Fundo do chão
      const floorRgb = md === 'real' ? FLOOR_REAL : FLOOR_SIM
      ctx.fillStyle = `rgb(${floorRgb[0]},${floorRgb[1]},${floorRgb[2]})`
      ctx.fillRect(0, horizon, W, floorH + 2)

      // Estrelas a oscilar suavemente (céu por cima do horizonte)
      for (const s of stars) {
        const tw = 0.5 + 0.5 * Math.sin(s.phase + now * 0.0007 * s.speed * (red ? 0.25 : 1))
        ctx.globalAlpha = tw * 0.85
        ctx.fillStyle = md === 'real' ? '#bfefff' : '#ffe4c8'
        ctx.beginPath()
        ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2)
        ctx.fill()
      }
      ctx.globalAlpha = 1

      // Poeira de luz
      if (FX.particles.enabled && dust.length) {
        for (const p of dust) {
          p.x += p.vx * (dt / 16.7)
          p.y += p.vy * (dt / 16.7)
          if (p.y < -4) { p.y = H + 4; p.x = Math.random() * W }
          if (p.x < -4) p.x = W + 4
          if (p.x > W + 4) p.x = -4
          ctx.globalAlpha = p.a
          ctx.fillStyle = `rgb(${sc[0]},${sc[1]},${sc[2]})`
          ctx.beginPath()
          ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2)
          ctx.fill()
        }
        ctx.globalAlpha = 1
      }


      // Linhas do chão em perspetiva
      const lineCount = lightRef.current ? FX.floor.linesLight : FX.floor.lines
      const speedFactor = red ? 0.35 : 1
      let ampFactor = FX.intensity * (red ? 0.45 : 1)
      if (m === 'error') ampFactor *= 1.8
      if (m === 'loading') ampFactor *= 1.3 * (1 + Math.sin(now / 300) * 0.18)
      if (m === 'v-listen' || m === 'v-speak') ampFactor *= 1 + v.amplitude * 1.6
      if (m === 'v-proc') ampFactor *= 1.15

      const activeRipples = ripples.filter((r) => now - r.born < FX.floor.rippleMs)
      const horizonGlow = md === 'real' ? 'rgba(21,150,176,0.20)' : 'rgba(255,138,92,0.22)'
      ctx.fillStyle = horizonGlow
      ctx.fillRect(0, horizon - 1, W, 2)

      const stepX = Math.max(6, W / 90)
      for (let i = 0; i < lineCount; i++) {
        const u = i / Math.max(1, lineCount - 1)
        const yBase = horizon + floorH * u * u
        const depthAmp = (0.25 + u * 1.5) * FX.floor.amplitude * ampFactor
        ctx.beginPath()
        ctx.moveTo(0, H + 2)
        ctx.lineTo(0, yBase)
        for (let x = 0; x <= W + stepX; x += stepX) {
          let dy = 0
          // Sinusoides sobrepostas a deslizar para o utilizador
          dy += Math.sin(x * 0.012 + now * 0.0016 * speedFactor + i * 0.7) * depthAmp * 0.55
          dy += Math.sin(x * 0.028 - now * 0.0022 * speedFactor + i * 1.3) * depthAmp * 0.3
          dy += Math.sin(x * 0.004 + now * 0.0009 * speedFactor + u * 6) * depthAmp * 0.45
          // Componente extra de frequência da voz
          if (v.state === 'listen' || v.state === 'speak') {
            dy += Math.sin(x * 0.055 + now * 0.006 * speedFactor) * depthAmp * v.amplitude * 0.9
          }
          // Ripples do rato/pulso
          for (const r of activeRipples) {
            const age = (now - r.born) / FX.floor.rippleMs
            const dist = Math.hypot(x - r.x, yBase - r.y)
            const wavefront = age * r.radius
            const env = Math.max(0, 1 - Math.abs(dist - wavefront) / 90) * (1 - age) * r.strength
            dy += Math.sin(dist * 0.08 - age * 14) * env * 16 * (0.4 + u)
          }
          ctx.lineTo(x, yBase + dy)
        }
        ctx.lineTo(W, H + 2)
        ctx.closePath()
        ctx.fillStyle = `rgb(${floorRgb[0]},${floorRgb[1]},${floorRgb[2]})`
        ctx.fill()
        // Linha visível (cor do humor suavizada)
        ctx.beginPath()
        for (let x = 0; x <= W + stepX; x += stepX) {
          const y = yBase + Math.sin(x * 0.012 + now * 0.0016 * speedFactor + i * 0.7) * depthAmp * 0.55
          if (x === 0) ctx.moveTo(x, y)
          else ctx.lineTo(x, y)
        }
        ctx.strokeStyle = `rgba(${sc[0]},${sc[1]},${sc[2]},${0.35 + u * 0.55})`
        ctx.lineWidth = 1 + u * 1.4
        ctx.stroke()
      }

      // Equalizador de voz no horizonte (72 barras, envelope em sino)
      if (v.state === 'listen' || v.state === 'speak') {
        const bars = lightRef.current ? FX.eq.barsLight : FX.eq.bars
        const a = Math.max(0.12, v.amplitude)
        const barW = W / bars
        for (let i = 0; i < bars; i++) {
          const bell = Math.exp(-Math.pow((i - bars / 2) / (bars * 0.42), 2))
          const mod = 0.55 + 0.45 * Math.sin(now * 0.008 + i * 0.7)
          const h = FX.eq.maxHeight * a * bell * mod * (red ? 0.5 : 1)
          ctx.fillStyle = `rgba(${sc[0]},${sc[1]},${sc[2]},${0.55 + bell * 0.4})`
          ctx.fillRect(i * barW + barW * 0.2, horizon - h, barW * 0.6, h)
        }
      }
    }

    raf = window.requestAnimationFrame(frame)

    return () => {
      window.cancelAnimationFrame(raf)
      ro?.disconnect()
      window.removeEventListener('resize', resize)
      window.removeEventListener('pointermove', onMove)
      window.removeEventListener('pointerdown', onDown)
      window.removeEventListener('dream-pulse', onPulse)
      document.removeEventListener('visibilitychange', onVis)
      ripples.length = 0
    }
  }, [])

  if (noCanvas) {
    return (
      <div
        aria-hidden="true"
        className={className}
        style={{ background: 'linear-gradient(to bottom, transparent 60%, #12062b 60%)' }}
      />
    )
  }

  return <canvas ref={canvasRef} aria-hidden="true" className={className} style={{ display: 'block' }} />
}

