/**
 * VoiceSubtitles — legendas flutuantes (.fcf-subtitles) acima da barra de abas.
 * Mostra também legendas do Briefing falado quando `briefingText` está ativo.
 */
import { useEffect, useState } from 'react'
import { useVoiceUi } from './voiceUiStore'

export function VoiceSubtitles({ briefingText }: { briefingText?: string | null } = {}) {
  const voice = useVoiceUi()
  const [holdVisible, setHoldVisible] = useState(false)
  const [typedState, setTypedState] = useState({ source: '', text: '' })
  const phase =
    briefingText || voice.briefingActive || voice.state === 'speak'
      ? 'speak'
      : voice.state === 'listen'
        ? 'listen'
        : voice.state === 'proc'
          ? 'proc'
          : 'idle'

  const active =
    Boolean(briefingText) ||
    voice.briefingActive ||
    voice.state === 'listen' ||
    voice.state === 'speak' ||
    voice.state === 'proc'

  useEffect(() => {
    if (active) {
      const onTimer = window.setTimeout(() => setHoldVisible(true), 0)
      return () => window.clearTimeout(onTimer)
    }
    const offTimer = window.setTimeout(() => setHoldVisible(false), 7000)
    return () => window.clearTimeout(offTimer)
  }, [active])

  useEffect(() => {
    const t = voice.transcript
    if (!t) return
    let i = 0
    const id = window.setInterval(() => {
      i += 1
      setTypedState({ source: t, text: t.slice(0, i) })
      if (i >= t.length) window.clearInterval(id)
    }, 24)
    return () => window.clearInterval(id)
  }, [voice.transcript])

  const typed = typedState.source === voice.transcript ? typedState.text : ''

  const hasVoiceContent =
    voice.state !== 'off' &&
    Boolean(voice.transcript || voice.responseText || voice.state === 'listen' || voice.state === 'speak' || voice.state === 'proc')

  const show = (active || holdVisible) && (Boolean(briefingText) || hasVoiceContent)

  if (!show) return null

  const eqBars = (toneClass: string) => (
    <span className={`fcf-voice-bars mr-2 align-middle ${toneClass}`} aria-hidden="true">
      <span /><span /><span /><span /><span />
    </span>
  )

  return (
    <div className="fcf-subtitles text-center" data-on="true" data-voice-phase={phase} aria-live="polite">
      {briefingText ? (
        <p>
          {eqBars('text-[#fbbf24]')}
          <b>Briefing Sentinela:</b> {briefingText}
        </p>
      ) : (
        <>
          {voice.transcript ? (
            <p>
              {phase === 'listen' ? eqBars('text-[#22d3ee]') : null}
              <b>Ouvi:</b> {typed}
              <span aria-hidden="true" className="animate-pulse">▍</span>
            </p>
          ) : null}
          {voice.responseText ? (
            <p className="mt-1">
              {phase === 'speak' ? eqBars('text-[#fbbf24]') : null}
              <b>Resposta:</b> {voice.responseText}
            </p>
          ) : null}
          {!voice.transcript && !voice.responseText ? (
            <p>
              {voice.state === 'listen' ? eqBars('text-[#22d3ee]') : voice.state === 'speak' ? eqBars('text-[#fbbf24]') : null}
              {voice.state === 'listen' ? 'A ouvir…' : voice.state === 'proc' ? 'A processar…' : 'A falar…'}
            </p>
          ) : null}
        </>
      )}
    </div>
  )
}
