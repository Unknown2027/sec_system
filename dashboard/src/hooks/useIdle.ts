import { useEffect, useRef, useState } from 'react'

/**
 * Sonolência do olho: true após `seconds` sem interação (movimento do rato,
 * toque ou tecla). Qualquer input acorda imediatamente.
 */
export function useIdle(seconds = 20): boolean {
  const [idle, setIdle] = useState(false)
  const timer = useRef<number | null>(null)

  useEffect(() => {
    if (typeof window === 'undefined') return
    const arm = () => {
      if (timer.current !== null) window.clearTimeout(timer.current)
      setIdle(false)
      timer.current = window.setTimeout(() => setIdle(true), seconds * 1000)
    }
    const wake = () => arm()
    const events: Array<keyof WindowEventMap> = ['pointermove', 'pointerdown', 'keydown', 'touchstart']
    for (const ev of events) window.addEventListener(ev, wake, { passive: true })
    arm()
    return () => {
      for (const ev of events) window.removeEventListener(ev, wake)
      if (timer.current !== null) window.clearTimeout(timer.current)
    }
  }, [seconds])

  return idle
}
