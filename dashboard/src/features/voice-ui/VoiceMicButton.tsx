/**
 * VoiceMicButton — botão de microfone redondo (44px) da barra de abas.
 * Emite apenas eventos start/stop do push-to-talk para o hook do Prompt 13:
 *  - segurar (pointerdown/key V) = gravar enquanto segura
 *  - toque curto <250ms = gravar ~2,5s (auto-stop)
 * Estado visual: ciano com anel pulsante ao ouvir; desativado (opacidade
 * reduzida) quando state='off'. Nada aqui faz rede nem executa ações.
 */
import { useEffect, useRef } from 'react'
import { useVoiceUi } from './voiceUiStore'
import { cx } from '../../lib/format'

export interface VoiceMicButtonProps {
  onStart: () => void
  onStop: () => void
  /** Nº de ms que define "toque curto" (auto-stop ~2,5s). */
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

  // Tecla V = segurar (ignora em campos de texto/select).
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
      className={cx(
        'dream-focus relative flex h-11 w-11 shrink-0 items-center justify-center rounded-full border transition',
        disabled
          ? 'cursor-not-allowed border-white/15 text-slate-500 opacity-40'
          : listening
            ? 'dream-mic-live border-cyan-300/80 bg-cyan-400/25 text-cyan-100'
            : voice.state === 'speak'
              ? 'border-amber-300/80 bg-amber-400/20 text-amber-100'
              : voice.state === 'proc'
                ? 'border-violet-300/80 bg-violet-400/20 text-violet-100'
                : 'border-white/30 bg-white/10 text-slate-100 hover:border-[var(--accent-border)]',
      )}
      onPointerDown={(e) => {
        e.preventDefault()
        downAt.current = Date.now()
        start()
      }}
      onPointerUp={() => {
        const held = downAt.current !== null ? Date.now() - downAt.current : 9999
        downAt.current = null
        if (held < tapMaxMs) {
          // Toque curto: grava ~2,5s e para sozinho.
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
          // Toque curto por teclado: auto-stop.
          autoStop.current = window.setTimeout(() => stop(), tapRecordMs)
        }
      }}
    >
      <span aria-hidden="true" className="text-lg leading-none">🎙</span>
      <span className="sr-only">Push-to-Talk (segura, ou tecla V)</span>
    </button>
  )
}
