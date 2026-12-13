/**
 * WaveFloor — canvas fullscreen (.fcf-canvas) com estrelas acima do horizonte
 * (64%) e ~30 linhas de onda em perspetiva por baixo, reagindo a rato, cliques,
 * incidentes e equalizador de voz.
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
  return [
    Math.round(a[0] + (b[0] - a[0]) * t),
    Math.round(a[1] + (b[1] - a[1]) * t),
    Math.round(a[2] + (b[2] - a[2]) * t),
  ]
}

const FLOOR_SIM: [number, number, number] = [14, 7, 34] // #0e0722
const FLOOR_REAL: [number, number, number] = [4, 19, 33] // #041321
const LINE_SIM: [number, number, number] = [214, 148, 122] // tom pêssego/cobre suave da referência
const LINE_REAL: [number, number, number] = [94, 234, 212]

export function WaveFloor({ mood, mode, className }: WaveFloorProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null)
  const voice = useVoiceUi()
  const scene = useScene()
  const reduced = useReducedMotion()
  const [noCanvas, setNoCanvas] = useState(false)
  const moodRef = useRef(mood)
  const modeRef = useRef(mode)
  const reducedRef = useRef(reduced)
  const voiceRef = useRef(voice)
  useEffect(() => {
    moodRef.current = mood
    modeRef.current = mode
    reducedRef.current = reduced
    voiceRef.current = voice
  }, [mood, mode, reduced, voice])
  const lightRef = useRef(false)
  const smoothColorRef = useRef<[number, number, number]>(mode === 'real' ? LINE_REAL : LINE_SIM)
  const prevPulse = useRef(scene.incidentPulse)

  useEffect(() => {
    if (scene.incidentPulse > prevPulse.current) {
      prevPulse.current = scene.incidentPulse
      const canvas = canvasRef.current
      if (canvas) {
        const rect = canvas.getBoundingClientRect()
        window.dispatchEvent(
          new CustomEvent('dream-pulse', {
            detail: { x: rect.left + rect.width * (0.3 + Math.random() * 0.4), y: rect.top + rect.height * 0.78 },
          }),
        )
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
    let phaseTime = performance.now()
    let fpsAcc = 0
    let fpsFrames = 0
    let fpsSince = performance.now()
    let lowSince: number | null = null
    let W = 0
    let H = 0
    let stars: Star[] = []
    let dust: Array<{ x: number; y: number; r: number; vy: number; vx: number; a: number }> = []
    const ripples: Ripple[] = []
    let tunnelStart = -1
    let tunnelDuration = 560

    const resize = () => {
      const rect = canvas.getBoundingClientRect()
      const dpr = Math.min(FX.floor.maxDpr, window.devicePixelRatio || 1)
      W = Math.max(1, rect.width)
      H = Math.max(1, rect.height)
      canvas.width = Math.round(W * dpr)
      canvas.height = Math.round(H * dpr)
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0)
      const starCount = lightRef.current ? 50 : 120
      stars = Array.from({ length: starCount }, () => ({
        x: Math.random() * W,
        y: Math.random() * H * FX.floor.horizonRatio * 0.88,
        r: 0.5 + Math.random() * 1.4,
        phase: Math.random() * Math.PI * 2,
        speed: 0.4 + Math.random() * 1.3,
      }))
      if (FX.particles.enabled) {
        const n = lightRef.current ? FX.particles.countLight : FX.particles.count
        dust = Array.from({ length: n }, () => ({
          x: Math.random() * W,
          y: Math.random() * H,
          r: 0.7 + Math.random() * 1.8,
          vy: -(0.06 + Math.random() * 0.24),
          vx: (Math.random() - 0.5) * 0.14,
          a: 0.06 + Math.random() * 0.24,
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
      if (y < H * FX.floor.horizonRatio * 0.85) return
      ripples.push({ x, y, born: performance.now(), radius, strength })
      while (ripples.length > FX.floor.maxRipples) ripples.shift()
    }

    const onMove = (e: PointerEvent) => {
      if (reducedRef.current) return
      addRipple(e.clientX, e.clientY, FX.floor.rippleRadius, 0.45)
    }
    const onDown = (e: PointerEvent) => {
      addRipple(e.clientX, e.clientY, FX.floor.pulseRadius, 1)
    }
    const onPulse = (e: Event) => {
      const d = (e as CustomEvent<{ x: number; y: number }>).detail
      if (d) addRipple(d.x, d.y, FX.floor.pulseRadius * 0.8, 0.9)
    }
    const onTunnel = (e: Event) => {
      if (reducedRef.current) return
      const d = (e as CustomEvent<{ durationMs?: number }>).detail
      tunnelStart = performance.now()
      tunnelDuration = Math.max(250, Math.min(1200, d?.durationMs ?? 560))
    }
    window.addEventListener('pointermove', onMove, { passive: true })
    window.addEventListener('pointerdown', onDown, { passive: true })
    window.addEventListener('dream-pulse', onPulse)
    window.addEventListener('dream-tunnel', onTunnel)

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
      const vState = v.briefingActive ? 'speak' : v.state
      const vAmp = v.briefingActive ? v.briefingAmplitude : v.amplitude
      const horizon = H * FX.floor.horizonRatio
      const floorH = Math.max(1, H - horizon)

      let tunnelEnergy = 0
      let tunnelProgress = 0
      if (tunnelStart >= 0 && !red) {
        const elapsed = now - tunnelStart
        if (elapsed < tunnelDuration) {
          tunnelProgress = elapsed / tunnelDuration
          tunnelEnergy = Math.sin(tunnelProgress * Math.PI)
        } else {
          tunnelStart = -1
        }
      }

      ctx.clearRect(0, 0, W, H)

      const baseLine: [number, number, number] = md === 'real' ? LINE_REAL : LINE_SIM
      const moodHex = MOOD_COLORS[m as keyof typeof MOOD_COLORS] ?? MOOD_COLORS.normal
      const moodRgb = hexToRgb(moodHex)
      const target: [number, number, number] = m === 'normal' ? baseLine : moodRgb
      const sm = smoothColorRef.current
      const k = 1 - Math.pow(0.02, dt / 1000)
      smoothColorRef.current = lerpRgb(sm, target, Math.min(1, k))
      const sc = smoothColorRef.current

      // Estrelas no céu (acima do horizonte)
      for (const s of stars) {
        const tw = 0.4 + 0.6 * Math.sin(s.phase + now * 0.0007 * s.speed * (red ? 0.25 : 1))
        ctx.globalAlpha = tw * 0.65
        ctx.fillStyle = md === 'real' ? '#bfefff' : '#f3eaff'
        ctx.beginPath()
        ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2)
        ctx.fill()
      }
      ctx.globalAlpha = 1

      // Poeira de luz subtil
      if (FX.particles.enabled && dust.length) {
        for (const p of dust) {
          p.x += p.vx * (dt / 16.7)
          p.y += p.vy * (dt / 16.7)
          if (p.y < -4) { p.y = H + 4; p.x = Math.random() * W }
          if (p.x < -4) p.x = W + 4
          if (p.x > W + 4) p.x = -4
          ctx.globalAlpha = p.a * 0.6
          ctx.fillStyle = `rgb(${sc[0]},${sc[1]},${sc[2]})`
          ctx.beginPath()
          ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2)
          ctx.fill()
        }
        ctx.globalAlpha = 1
      }

      // Fundo base do chão (abaixo do horizonte)
      const floorRgb = md === 'real' ? FLOOR_REAL : FLOOR_SIM
      ctx.fillStyle = `rgb(${floorRgb[0]},${floorRgb[1]},${floorRgb[2]})`
      ctx.fillRect(0, horizon, W, floorH + 2)

      // Linhas do chão em perspetiva
      const lineCount = lightRef.current ? FX.floor.linesLight : FX.floor.lines
      const speedFactor = red ? 0.35 : 1
      phaseTime += dt * (speedFactor + tunnelEnergy * 5.2)
      let ampFactor = FX.intensity * (red ? 0.45 : 1)
      if (m === 'error') ampFactor *= 1.8
      if (m === 'loading') ampFactor *= 1.3 * (1 + Math.sin(now / 300) * 0.18)
      if (vState === 'listen' || vState === 'speak') ampFactor *= 1 + vAmp * 1.65
      if (m === 'v-proc') ampFactor *= 1.15
      if (tunnelEnergy > 0.01) ampFactor *= 1 + tunnelEnergy * 0.75

      const activeRipples = ripples.filter((r) => now - r.born < FX.floor.rippleMs)
      const stepX = Math.max(8, W / 84)

      for (let i = 0; i < lineCount; i++) {
        const u = i / Math.max(1, lineCount - 1)
        const yBase = horizon + floorH * (u * u)
        const depthAmp = (0.2 + u * 1.45) * FX.floor.amplitude * ampFactor

        const pts: Array<[number, number]> = []
        for (let x = 0; x <= W + stepX; x += stepX) {
          let dy = 0
          dy += Math.sin(x * 0.011 + phaseTime * 0.0014 + i * 0.72) * depthAmp * 0.55
          dy += Math.sin(x * 0.024 - phaseTime * 0.0019 + i * 1.35) * depthAmp * 0.3
          dy += Math.sin(x * 0.0045 + phaseTime * 0.0008 + u * 6) * depthAmp * 0.45
          if (vState === 'listen' || vState === 'speak') {
            dy += Math.sin(x * 0.055 + phaseTime * 0.006) * depthAmp * vAmp * 0.95
          }
          for (const r of activeRipples) {
            const age = (now - r.born) / FX.floor.rippleMs
            const dist = Math.hypot(x - r.x, yBase - r.y)
            const wavefront = age * r.radius
            const env = Math.max(0, 1 - Math.abs(dist - wavefront) / 90) * (1 - age) * r.strength
            dy += Math.sin(dist * 0.08 - age * 14) * env * 14 * (0.4 + u)
          }
          pts.push([x, yBase + dy])
        }

        // Preenchimento opaco da camada de onda
        ctx.beginPath()
        ctx.moveTo(0, H + 2)
        for (let pIdx = 0; pIdx < pts.length; pIdx++) {
          ctx.lineTo(pts[pIdx]![0], pts[pIdx]![1])
        }
        ctx.lineTo(W, H + 2)
        ctx.closePath()
        ctx.fillStyle = `rgb(${floorRgb[0]},${floorRgb[1]},${floorRgb[2]})`
        ctx.fill()

        // Traço exato da crista da onda
        ctx.beginPath()
        for (let pIdx = 0; pIdx < pts.length; pIdx++) {
          const [px, py] = pts[pIdx]!
          if (pIdx === 0) ctx.moveTo(px, py)
          else ctx.lineTo(px, py)
        }
        ctx.strokeStyle = `rgba(${sc[0]},${sc[1]},${sc[2]},${Math.min(1, 0.28 + u * 0.55 + tunnelEnergy * 0.2)})`
        ctx.lineWidth = 0.8 + u * 1.2 + tunnelEnergy * 0.5
        ctx.stroke()
      }

      // Efeitos visuais distintos de Voz Input (listen: osciloscópio + barras ciano) e Output (speak: feixes dourados espelhados)
      if (vState === 'listen' || vState === 'speak') {
        const bars = lightRef.current ? FX.eq.barsLight : FX.eq.bars
        const a = Math.max(0.18, vAmp)
        const barW = W / bars

        if (vState === 'speak') {
          const grad = ctx.createRadialGradient(W * 0.5, horizon, 8, W * 0.5, horizon, W * 0.42)
          grad.addColorStop(0, `rgba(251,191,36,${0.26 * a})`)
          grad.addColorStop(1, 'rgba(251,191,36,0)')
          ctx.fillStyle = grad
          ctx.fillRect(0, horizon - 90, W, 180)
        }

        for (let i = 0; i < bars; i++) {
          const bell = Math.exp(-Math.pow((i - bars / 2) / (bars * 0.42), 2))
          const mod = 0.5 + 0.5 * Math.sin(now * (vState === 'listen' ? 0.012 : 0.0085) + i * 0.65)
          const h = FX.eq.maxHeight * a * bell * mod * (red ? 0.5 : 1.1)
          const rgb = vState === 'speak' ? '251,191,36' : '34,211,238'
          ctx.fillStyle = `rgba(${rgb},${0.45 + bell * 0.5})`
          ctx.fillRect(i * barW + barW * 0.2, horizon - h, barW * 0.6, h)
          if (vState === 'speak') {
            ctx.fillStyle = `rgba(253,230,138,${0.18 + bell * 0.24})`
            ctx.fillRect(i * barW + barW * 0.2, horizon + 1, barW * 0.6, h * 0.42)
          }
        }

        if (vState === 'listen') {
          ctx.save()
          ctx.beginPath()
          const waveStep = Math.max(6, W / 96)
          for (let x = 0; x <= W; x += waveStep) {
            const norm = (x - W * 0.5) / (W * 0.45)
            const env = Math.exp(-norm * norm * 1.4)
            const y =
              horizon -
              Math.sin(x * 0.045 - now * 0.014) * (10 + 34 * a) * env -
              Math.cos(x * 0.09 + now * 0.02) * 10 * a * env
            if (x === 0) ctx.moveTo(x, y)
            else ctx.lineTo(x, y)
          }
          ctx.strokeStyle = `rgba(165,243,252,${0.55 + a * 0.4})`
          ctx.lineWidth = 2
          ctx.shadowColor = 'rgba(34,211,238,0.8)'
          ctx.shadowBlur = 10
          ctx.stroke()
          ctx.restore()
        }
      }

      // Túnel de Velocidade (disparado nas transições de secção)
      if (tunnelEnergy > 0.01) {
        const cx = W * 0.5
        const cy = H * 0.27
        const maxR = Math.hypot(W, H) * 0.72
        const streakColor = md === 'real' ? '94,234,212' : '255,178,122'
        const coreColor = md === 'real' ? '34,211,238' : '167,139,250'

        ctx.save()
        // Anéis do túnel em expansão rápida
        for (let rIdx = 0; rIdx < 4; rIdx++) {
          const rp = (tunnelProgress * 1.4 + rIdx * 0.24) % 1
          const rx = (50 + rp * W * 0.65)
          const ry = (24 + rp * H * 0.42)
          ctx.beginPath()
          ctx.ellipse(cx, cy, rx, ry, 0, 0, Math.PI * 2)
          ctx.strokeStyle = `rgba(${coreColor},${(1 - rp) * tunnelEnergy * 0.5})`
          ctx.lineWidth = 1.2 + rp * 2.4
          ctx.stroke()
        }

        // Raios radiais de hipervelocidade a partir do olho
        const rayCount = lightRef.current ? 36 : 72
        for (let i = 0; i < rayCount; i++) {
          const ang = (i / rayCount) * Math.PI * 2 + (i % 3) * 0.03
          const speedOffset = ((tunnelProgress * (1.2 + (i % 5) * 0.18) + (i % 7) * 0.09) % 1)
          const r0 = 36 + speedOffset * maxR * 0.55
          const r1 = r0 + 48 + tunnelEnergy * 140
          ctx.beginPath()
          ctx.moveTo(cx + Math.cos(ang) * r0, cy + Math.sin(ang) * r0 * 0.62)
          ctx.lineTo(cx + Math.cos(ang) * r1, cy + Math.sin(ang) * r1 * 0.62)
          ctx.strokeStyle = i % 2 === 0
            ? `rgba(${streakColor},${tunnelEnergy * 0.58})`
            : `rgba(${coreColor},${tunnelEnergy * 0.48})`
          ctx.lineWidth = 1.1 + speedOffset * 1.6
          ctx.stroke()
        }
        ctx.restore()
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
      window.removeEventListener('dream-tunnel', onTunnel)
      document.removeEventListener('visibilitychange', onVis)
      ripples.length = 0
    }
  }, [])

  if (noCanvas) {
    return (
      <div
        aria-hidden="true"
        className={className ?? 'fcf-canvas'}
        style={{ background: 'linear-gradient(to bottom, transparent 64%, #0e0722 64%)' }}
      />
    )
  }

  return <canvas ref={canvasRef} aria-hidden="true" className={className ?? 'fcf-canvas'} />
}
