/**
 * VoiceSubtitles — legendas flutuantes por cima da barra de abas (centradas).
 * "Ouvi: <transcrição>" aparece letra a letra; "Resposta: <texto>".
 * Surgem ao ouvir/falar e desaparecem 7s depois do fim. aria-live polite.
 */
import { useEffect, useState } from 'react'
import { useVoiceUi } from './voiceUiStore'

export function VoiceSubtitles() {
  const voice = useVoiceUi()
  const [visible, setVisible] = useState(false)
  const [typed, setTyped] = useState('')
  const active = voice.state === 'listen' || voice.state === 'speak' || voice.state === 'proc'

  // Mostrar enquanto ativo; esconder 7s após o fim.
  useEffect(() => {
    if (active) {
      setVisible(true)
      return
    }
    if (!visible) return
    const t = window.setTimeout(() => setVisible(false), 7000)
    return () => window.clearTimeout(t)
  }, [active, visible])

  // Transcrição letra a letra.
  useEffect(() => {
    setTyped('')
    if (!voice.transcript) return
    let i = 0
    const id = window.setInterval(() => {
      i += 1
      setTyped(voice.transcript.slice(0, i))
      if (i >= voice.transcript.length) window.clearInterval(id)
    }, 24)
    return () => window.clearInterval(id)
  }, [voice.transcript])

  if (!visible || voice.state === 'off') return null
  if (!voice.transcript && !voice.responseText && !active) return null

  return (
    <div
      className="pointer-events-none fixed inset-x-0 bottom-24 z-40 mx-auto w-[min(92vw,560px)]"
      aria-live="polite"
    >
      <div className="dream-card px-4 py-3 text-center shadow-2xl">
        {voice.transcript ? (
          <p className="text-sm text-slate-100">
            <span className="font-bold text-cyan-200">Ouvi:</span> {typed}
            <span aria-hidden="true" className="animate-pulse">▍</span>
          </p>
        ) : null}
        {voice.responseText ? (
          <p className="mt-1 text-sm text-amber-100">
            <span className="font-bold">Resposta:</span> {voice.responseText}
          </p>
        ) : null}
        {active && !voice.transcript && !voice.responseText ? (
          <p className="text-sm text-slate-300">
            {voice.state === 'listen' ? 'A ouvir…' : voice.state === 'proc' ? 'A processar…' : 'A falar…'}
          </p>
        ) : null}
      </div>
    </div>
  )
}
