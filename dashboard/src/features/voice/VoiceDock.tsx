/**
 * VoiceDock (Prompt 13): botão Push-to-Talk + estado visível + TTS.
 *
 * - Microfone só funciona por clique explícito (push-to-talk); nunca
 *   escuta contínua. Desligado por defeito (INV-1): sem opt-in do tenant
 *   a dock mostra apenas o estado "Desativado".
 * - Alertas falados automáticos ligados ao stream SSE (CRITICAL/canary)
 *   apenas com tts_alerts_enabled e sem mute (cooldown no hook).
 */
import { useEffect, useRef } from 'react'
import { api } from '../../api/client'
import { useSession } from '../../session/sessionContext'
import { Badge, GhostButton, PrimaryButton, Select } from '../../components/ui'
import { useVoiceAssistant } from './useVoiceAssistant'
import type { VoiceLang } from './useVoiceAssistant'
import type { SectionId } from '../../components/sections'
import { syncFromPrompt13, voiceUiStore } from '../voice-ui/voiceUiStore'

const STATE_LABEL: Record<string, string> = {
  off: 'Desativado',
  idle: 'Pronto',
  listening: 'Ouvindo…',
  processing: 'Processando…',
  speaking: 'Falando…',
  muted: 'Silenciado',
  unavailable: 'Indisponível',
}

export function VoiceDock(props: {
  enabled: boolean
  ttsAlerts: boolean
  onNavigate?: (dest: SectionId) => void
  onDraft?: (draft: Record<string, unknown>) => void
}) {
  const { identity, mode } = useSession()
  const voice = useVoiceAssistant(identity, props.enabled && mode === 'real', {
    onNavigate: (d) => props.onNavigate?.(d as SectionId),
    onDraft: props.onDraft,
  })
  const { state, transcript, response, muted } = voice

  // Olho Onírico (UI): espelha o estado real do Prompt 13 no voiceUiStore
  // para alimentar olho/anéis/equalizador/legendas/painel. Sem rede extra.
  const syncKey = `${state}|${muted}|${voice.lang}|${transcript}|${response?.speech_text ?? ''}|${response?.intent ?? ''}`
  const lastSyncKey = useRef('')
  useEffect(() => {
    if (lastSyncKey.current === syncKey) return
    lastSyncKey.current = syncKey
    syncFromPrompt13({
      state: state as never,
      transcript,
      responseText: response?.speech_text ?? '',
      muted,
      language: voice.lang,
      intent: response?.intent ?? null,
      data: response
        ? {
            requires_manual_confirmation: response.requires_manual_confirmation === true,
            text: response.speech_text,
            navigate_to: response.navigate_to,
            draft: response.draft,
          }
        : undefined,
    })
    if (!props.enabled) voiceUiStore.setEnabled(false)
  }, [syncKey, state, muted, voice.lang, transcript, response, props.enabled])

  // Push-to-talk vindo da TabDock (Olho Onírico): eventos leves, sem rede nova.
  useEffect(() => {
    const onPtt = (e: Event) => {
      const phase = (e as CustomEvent<{ phase?: string }>).detail?.phase
      if (phase === 'start') voice.startListening()
      else if (phase === 'stop') voice.stopListening()
    }
    const onCmd = (e: Event) => {
      const text = (e as CustomEvent<{ text?: string }>).detail?.text
      if (text) void voice.sendTranscript(text)
    }
    const onMute = () => voice.toggleMute()
    const onLang = (e: Event) => {
      const lang = (e as CustomEvent<{ lang?: VoiceLang }>).detail?.lang
      if (lang) voice.setLang(lang)
    }
    window.addEventListener('dream-voice-ptt', onPtt)
    window.addEventListener('dream-voice-command', onCmd)
    window.addEventListener('dream-voice-toggle-mute', onMute)
    window.addEventListener('dream-voice-lang', onLang)
    return () => {
      window.removeEventListener('dream-voice-ptt', onPtt)
      window.removeEventListener('dream-voice-command', onCmd)
      window.removeEventListener('dream-voice-toggle-mute', onMute)
      window.removeEventListener('dream-voice-lang', onLang)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [voice.startListening, voice.stopListening, voice.sendTranscript, voice.toggleMute, voice.setLang])

  // Amplitude visual derivada do estado REAL:
  // ao ouvir: usa RMS real do microfone (AnalyserNode) ou atividade da transcrição;
  // ao falar: cadência silábica + picos de SpeechSynthesis.onboundary.
  const syllablePulseRef = useRef(0)
  useEffect(() => {
    const onSyllable = () => {
      syllablePulseRef.current = 0.42
    }
    window.addEventListener('dream-voice-syllable', onSyllable)
    return () => window.removeEventListener('dream-voice-syllable', onSyllable)
  }, [])

  useEffect(() => {
    if (state !== 'listening' && state !== 'speaking') {
      voiceUiStore.setAmplitude(0)
      return
    }
    const id = window.setInterval(() => {
      const t = performance.now()
      if (state === 'listening') {
        const mic = voice.inputLevel
        const base = mic > 0.03 ? mic : 0.34 + Math.min(0.45, transcript.length / 120)
        const wave = 0.8 + 0.25 * Math.sin(t * 0.012)
        voiceUiStore.setAmplitude(Math.max(0.12, Math.min(1, base * wave)))
      } else {
        syllablePulseRef.current *= 0.72
        const cadence = 0.48 + 0.32 * Math.abs(Math.sin(t * 0.011)) + syllablePulseRef.current
        voiceUiStore.setAmplitude(Math.max(0.18, Math.min(1, cadence)))
      }
    }, 65)
    return () => {
      window.clearInterval(id)
      voiceUiStore.setAmplitude(0)
    }
  }, [state, transcript, voice.inputLevel])

  // Alertas falados automáticos do stream (opt-in): CRITICAL ou canary_hit.
  useEffect(() => {
    if (!props.ttsAlerts || mode !== 'real' || !identity) return
    const es = api.streamIncidents((inc) => {
      const isCanary = inc.attack_stage === 'canary_hit' || (inc.stages ?? []).includes('canary_hit')
      if (inc.severity === 2 || isCanary) {
        voice.announceAlert(`Alerta crítico: ${inc.title}. ${inc.rationale || ''}`.slice(0, 220))
      }
    })
    return () => es.close()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.ttsAlerts, mode, identity])

  if (!props.enabled) {
    return (
      <div className="flex items-center gap-2 rounded-xl border border-edge bg-panel px-3 py-2" data-testid="voice-dock">
        <Badge tone="neutral">🎙 Voz desativada (INV-1)</Badge>
        <span className="text-xs text-muted">Assistente de voz desligado por defeito — ativa o opt-in do tenant.</span>
      </div>
    )
  }

  const busy = state === 'listening' || state === 'processing' || state === 'speaking'
  return (
    <div className="space-y-2 rounded-xl border border-edge bg-panel px-3 py-2" data-testid="voice-dock">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-xs font-bold uppercase tracking-wide text-muted">Assistente de voz</span>
        <Badge tone={state === 'listening' ? 'danger' : state === 'speaking' ? 'ok' : muted ? 'neutral' : 'accent'}>
          {muted && state !== 'speaking' ? 'Silenciado' : (STATE_LABEL[state] ?? state)}
        </Badge>
        <PrimaryButton
          type="button"
          onClick={() => (state === 'listening' ? voice.stopListening() : voice.startListening())}
          disabled={state === 'processing' || state === 'unavailable' || state === 'off'}
          aria-pressed={state === 'listening'}
        >
          {state === 'listening' ? '⏹ Parar de ouvir' : '🎙 Segurar para falar'}
        </PrimaryButton>
        <GhostButton type="button" onClick={voice.toggleMute} aria-pressed={muted}>
          {muted ? '🔊 Ativar som' : '🔇 Silenciar'}
        </GhostButton>
        <label className="text-xs text-muted" htmlFor="voice-lang">Idioma</label>
        <Select
          id="voice-lang"
          value={voice.lang}
          onChange={(e) => voice.setLang(e.target.value as VoiceLang)}
        >
          <option value="pt-PT">pt-PT</option>
          <option value="pt-BR">pt-BR</option>
          <option value="en-US">en-US</option>
        </Select>
        {busy ? <span className="text-xs text-muted">push-to-talk · frase curta</span> : null}
      </div>
      {transcript ? (
        <p className="text-sm text-slate-200" aria-live="polite">🎙 “{transcript}”</p>
      ) : null}
      {response?.speech_text ? (
        <p className="text-sm text-slate-300" aria-live="polite">{response.speech_text}</p>
      ) : null}
      {response?.requires_manual_confirmation ? (
        <p className="rounded-lg border border-warn/60 bg-warn/10 px-3 py-2 text-sm text-warn" role="alert">
          ⚠ Rascunho preenchido por voz — <strong>revise e confirme manualmente</strong>. A voz nunca executa ações críticas.
        </p>
      ) : null}
    </div>
  )
}
