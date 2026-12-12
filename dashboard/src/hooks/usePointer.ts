import { useEffect, useRef } from 'react'

export interface PointerState {
  /** Posição normalizada -1..1 em relação ao centro do ecrã. */
  nx: number
  ny: number
  /** Posição em pixels (viewport). */
  x: number
  y: number
  /** Distância normalizada ao centro do olho (0..~1.4) — dilata a pupila. */
  distToEye: number
  /** true se o último input foi toque. */
  touch: boolean
}

const neutral: PointerState = { nx: 0, ny: 0, x: 0, y: 0, distToEye: 1, touch: false }

/**
 * Segue o cursor/toque com coordenadas normalizadas. Escreve num ref
 * partilhado (sem re-renders): o olho e o parallax lêem via rAF.
 * `eyeCenterRef` opcional: ref para o elemento do olho (mede a distância).
 */
export function usePointer(
  eyeCenterRef?: React.RefObject<HTMLElement | null>,
): React.RefObject<PointerState> {
  const ref = useRef<PointerState>({ ...neutral })

  useEffect(() => {
    if (typeof window === 'undefined') return
    const onMove = (e: PointerEvent) => {
      const w = window.innerWidth || 1
      const h = window.innerHeight || 1
      const nx = Math.max(-1, Math.min(1, (e.clientX / w) * 2 - 1))
      const ny = Math.max(-1, Math.min(1, (e.clientY / h) * 2 - 1))
      let dist = 1
      const el = eyeCenterRef?.current
      if (el) {
        const r = el.getBoundingClientRect()
        const cx = r.left + r.width / 2
        const cy = r.top + r.height / 2
        const d = Math.hypot(e.clientX - cx, e.clientY - cy)
        dist = Math.min(1.4, d / Math.max(1, Math.hypot(r.width, r.height)))
      }
      ref.current = { nx, ny, x: e.clientX, y: e.clientY, distToEye: dist, touch: e.pointerType === 'touch' }
    }
    window.addEventListener('pointermove', onMove, { passive: true })
    return () => window.removeEventListener('pointermove', onMove)
  }, [eyeCenterRef])

  return ref
}
