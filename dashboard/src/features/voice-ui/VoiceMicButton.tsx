/**
 * VoiceMicButton — botão de microfone redondo (.fcf-mic) da barra de abas Sentinela.
 * Emite apenas eventos start/stop do push-to-talk para o hook do Prompt 13.
 */
import { useEffect, useRef } from 'react'
import { useVoiceUi } from './voiceUiStore'

export interface VoiceMicButtonProps {
  onStart: () => void
  onStop: () => void
  tapMaxMs?: number
  tapRecordMs?: number
}

function isEditable(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  const tag = target.tagName
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable
}

export function VoiceMicButton({ onStart, onStop, tapMaxMs = 250, tapRecordMs = 2500 }: VoiceMicButtonProps) {
  const voice = useVoiceUi()
  const downAt = useRef<number | null>(null)
  const autoStop = useRef<number | null>(null)
  const keyHeld = useRef(false)
  const disabled = voice.state === 'off'
  const listening = voice.state === 'listen'

  const clearAuto = () => {
    if (autoStop.current !== null) {
      window.clearTimeout(autoStop.current)
      autoStop.current = null
    }
  }

  const start = () => {
    if (disabled) return
    clearAuto()
    onStart()
  }
  const stop = () => {
    clearAuto()
    onStop()
  }

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (disabled || e.repeat) return
      if (e.key.toLowerCase() !== 'v') return
      if (e.ctrlKey || e.metaKey || e.altKey) return
      if (isEditable(e.target)) return
      keyHeld.current = true
      start()
    }
    const onKeyUp = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'v') return
      if (!keyHeld.current) return
      keyHeld.current = false
      stop()
    }
    window.addEventListener('keydown', onKeyDown)
    window.addEventListener('keyup', onKeyUp)
    return () => {
      window.removeEventListener('keydown', onKeyDown)
      window.removeEventListener('keyup', onKeyUp)
      clearAuto()
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [disabled])

  return (
    <button
      type="button"
      disabled={disabled}
      aria-label="Microfone — push-to-talk (segura, ou tecla V)"
      aria-pressed={listening}
      title="Push-to-Talk (segura, ou tecla V)"
      className="fcf-mic"
      onPointerDown={(e) => {
        e.preventDefault()
        downAt.current = Date.now()
        start()
      }}
      onPointerUp={() => {
        const held = downAt.current !== null ? Date.now() - downAt.current : 9999
        downAt.current = null
        if (held < tapMaxMs) {
          autoStop.current = window.setTimeout(() => stop(), tapRecordMs)
        } else {
          stop()
        }
      }}
      onPointerLeave={() => {
        if (downAt.current !== null && Date.now() - downAt.current >= tapMaxMs) stop()
      }}
      onKeyDown={(e) => {
        if (e.key === ' ' || e.key === 'Enter') {
          e.preventDefault()
          if (!e.repeat) start()
        }
      }}
      onKeyUp={(e) => {
        if ((e.key === ' ' || e.key === 'Enter') && downAt.current === null) {
          autoStop.current = window.setTimeout(() => stop(), tapRecordMs)
        }
      }}
    >
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3Z" />
        <path d="M19 10v2a7 7 0 0 1-14 0v-2" />
        <line x1="12" x2="12" y1="19" y2="22" />
      </svg>
      <span className="sr-only">Push-to-Talk (segura, ou tecla V)</span>
    </button>
  )
}
