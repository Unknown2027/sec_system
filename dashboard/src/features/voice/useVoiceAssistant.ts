/**
 * Hook do assistente de voz SOC (Prompt 13).
 *
 * STT: Web Speech API (SpeechRecognition) em modo push-to-talk — começa
 * apenas com ação explícita do operador e para no fim da frase. Sem
 * suporte, regrava com MediaRecorder (o backend recusa áudio sem STT
 * configurado: nunca inventa transcrições).
 *
 * TTS: window.speechSynthesis com seletor de idioma; mute rápido.
 * A voz NUNCA executa ações: drafts trazem requires_manual_confirmation.
 */
import { useCallback, useEffect, useRef, useState } from 'react'

export type VoiceState = 'off' | 'idle' | 'listening' | 'processing' | 'speaking' | 'muted' | 'unavailable'
export type VoiceLang = 'pt-PT' | 'pt-BR' | 'en-US'

export interface VoiceHandlers {
  onNavigate?: (dest: string) => void
  onDraft?: (draft: Record<string, unknown>) => void
}

import { api } from '../../api/client'
import type { SessionIdentity } from '../../api/client'
import type { VoiceCommandResponse } from '../../api/types'

// Tipos mínimos da Web Speech API (ausentes das libs DOM padrão).
interface SpeechRecognitionAlternativeLike { transcript: string }
interface SpeechRecognitionResultLike {
  readonly isFinal: boolean
  item(i: number): SpeechRecognitionAlternativeLike
  [index: number]: SpeechRecognitionAlternativeLike
}
interface SpeechRecognitionEventLike {
  readonly results: { length: number; item(i: number): SpeechRecognitionResultLike; [index: number]: SpeechRecognitionResultLike }
}
interface SpeechRecognitionLike {
  lang: string
  interimResults: boolean
  maxAlternatives: number
  onresult: ((e: SpeechRecognitionEventLike) => void) | null
  onerror: ((e: unknown) => void) | null
  onend: (() => void) | null
  start(): void
  stop(): void
  abort(): void
}
type SpeechRecognitionCtor = new () => SpeechRecognitionLike

export function useVoiceAssistant(
  identity: SessionIdentity | null,
  enabled: boolean,
  handlers: VoiceHandlers = {},
) {
  const core = useVoiceAssistantCore(handlers)
  const [response, setResponse] = useState<VoiceCommandResponse | null>(null)
  const { setState, setTranscript, mutedRef, langRef, speak, stopSpeaking, recRef, mediaRef } = core

  const sendTranscript = useCallback(async (text: string) => {
    if (!identity) return
    setState('processing')
    try {
      const r = await api.voiceCommand(identity, text, langRef.current)
      setResponse(r)
      if (r.navigate_to) core.handlersRef.current.onNavigate?.(r.navigate_to)
      if (r.draft) core.handlersRef.current.onDraft?.(r.draft)
      if (r.speech_text && !mutedRef.current) {
        speak(r.speech_text)
      } else {
        setState((s) => (s === 'processing' ? 'idle' : s))
      }
    } catch {
      setResponse({ intent: 'error', speech_text: 'Assistente de voz indisponível (verifica o opt-in do tenant).' })
      setState('idle')
    }
  }, [identity, langRef, mutedRef, setState, speak, core.handlersRef])

  /** Push-to-talk: clique para gravar UMA frase curta (nunca contínuo). */
  const startListening = useCallback(() => {
    if (!enabled || !identity) return
    const SR = (window as Window & { SpeechRecognition?: SpeechRecognitionCtor }).SpeechRecognition
      ?? (window as unknown as { webkitSpeechRecognition?: SpeechRecognitionCtor }).webkitSpeechRecognition
    if (SR) {
      const rec = new SR()
      rec.lang = langRef.current
      rec.interimResults = true
      rec.maxAlternatives = 1
      rec.onresult = (e: SpeechRecognitionEventLike) => {
        let txt = ''
        for (let i = 0; i < e.results.length; i++) txt += e.results[i]![0]!.transcript
        setTranscript(txt)
        if (e.results[e.results.length - 1]?.isFinal && txt.trim()) void sendTranscript(txt.trim())
      }
      rec.onerror = () => setState('idle')
      rec.onend = () => setState((s) => (s === 'listening' ? 'idle' : s))
      recRef.current = rec
      rec.start()
      setState('listening')
      return
    }
    // Fallback MediaRecorder → backend (recusa sem STT configurado).
    if (typeof navigator !== 'undefined' && navigator.mediaDevices?.getUserMedia && typeof MediaRecorder !== 'undefined') {
      void navigator.mediaDevices.getUserMedia({ audio: true }).then((stream) => {
        core.startAnalyser(stream)
        const mr = new MediaRecorder(stream)
        const chunks: Blob[] = []
        mr.ondataavailable = (e) => { if (e.data.size) chunks.push(e.data) }
        mr.onstop = () => {
          core.stopAnalyser()
          stream.getTracks().forEach((t) => t.stop())
          const blob = new Blob(chunks, { type: mr.mimeType || 'audio/webm' })
          const reader = new FileReader()
          reader.onload = () => {
            const b64 = String(reader.result ?? '').split(',')[1] ?? ''
            void api.voiceAudioCommand(identity, b64, langRef.current)
              .then((r) => { setResponse(r); if (r.speech_text && !mutedRef.current) speak(r.speech_text) })
              .catch(() => setResponse({
                intent: 'error',
                speech_text: `Áudio (${b64.length} chars) gravado, mas sem STT configurado no servidor — usa a transcrição textual.`,
              }))
              .finally(() => setState((s) => (s === 'processing' ? 'idle' : s)))
          }
          reader.readAsDataURL(blob)
          setState('processing')
        }
        mr.start()
        mediaRef.current = mr
        setState('listening')
      }).catch(() => setState('unavailable'))
      return
    }
    setState('unavailable')
  }, [core, enabled, identity, langRef, mediaRef, mutedRef, recRef, sendTranscript, setState, setTranscript, speak])

  useEffect(() => {
    setState(enabled ? 'idle' : 'off')
    if (!enabled) {
      stopSpeaking()
      core.stopAnalyser()
    }
  }, [enabled, setState, stopSpeaking, core.stopAnalyser])

  return {
    ...core,
    response, setResponse,
    startListening, sendTranscript,
    enabled,
  }
}

export function useVoiceAssistantCore(handlers: VoiceHandlers = {}) {
  const [state, setState] = useState<VoiceState>('idle')
  const [transcript, setTranscript] = useState('')
  const [lang, setLang] = useState<VoiceLang>('pt-PT')
  const [muted, setMuted] = useState(false)
  const [inputLevel, setInputLevel] = useState(0)
  const recRef = useRef<SpeechRecognitionLike | null>(null)
  const mediaRef = useRef<MediaRecorder | null>(null)
  const audioCtxRef = useRef<AudioContext | null>(null)
  const analyserRafRef = useRef<number>(0)
  const speakTimerRef = useRef<number | null>(null)
  const lastAlertAtRef = useRef(0)
  const handlersRef = useRef(handlers)
  const mutedRef = useRef(muted)
  const langRef = useRef(lang)
  useEffect(() => {
    handlersRef.current = handlers
    mutedRef.current = muted
    langRef.current = lang
  }, [handlers, muted, lang])

  const stopAnalyser = useCallback(() => {
    if (analyserRafRef.current) {
      window.cancelAnimationFrame(analyserRafRef.current)
      analyserRafRef.current = 0
    }
    if (audioCtxRef.current) {
      void audioCtxRef.current.close().catch(() => undefined)
      audioCtxRef.current = null
    }
    setInputLevel(0)
  }, [])

  const startAnalyser = useCallback((stream: MediaStream) => {
    stopAnalyser()
    if (typeof window === 'undefined') return
    const Ctor = window.AudioContext ?? (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext
    if (!Ctor) return
    try {
      const ctx = new Ctor()
      const src = ctx.createMediaStreamSource(stream)
      const analyser = ctx.createAnalyser()
      analyser.fftSize = 256
      src.connect(analyser)
      const buf = new Uint8Array(analyser.fftSize)
      audioCtxRef.current = ctx
      const sample = () => {
        analyser.getByteTimeDomainData(buf)
        let sum = 0
        for (let i = 0; i < buf.length; i++) {
          const v = (buf[i]! - 128) / 128
          sum += v * v
        }
        const rms = Math.sqrt(sum / buf.length)
        setInputLevel(Math.min(1, rms * 4.5))
        analyserRafRef.current = window.requestAnimationFrame(sample)
      }
      analyserRafRef.current = window.requestAnimationFrame(sample)
    } catch {
      /* fallback visual sem WebAudio */
    }
  }, [stopAnalyser])

  const speak = useCallback((text: string) => {
    if (typeof window === 'undefined' || !('speechSynthesis' in window)) return
    if (mutedRef.current) return
    if (speakTimerRef.current !== null) {
      window.clearTimeout(speakTimerRef.current)
      speakTimerRef.current = null
    }
    window.speechSynthesis.cancel()
    const u = new SpeechSynthesisUtterance(text)
    u.lang = langRef.current
    setState('speaking')
    u.onstart = () => setState('speaking')
    u.onboundary = () => {
      window.dispatchEvent(new CustomEvent('dream-voice-syllable'))
    }
    const finish = () => {
      if (speakTimerRef.current !== null) {
        window.clearTimeout(speakTimerRef.current)
        speakTimerRef.current = null
      }
      setState((s) => (s === 'speaking' ? 'idle' : s))
    }
    u.onend = finish
    u.onerror = finish
    window.speechSynthesis.speak(u)
    speakTimerRef.current = window.setTimeout(finish, Math.max(3000, Math.min(18000, text.length * 80)))
  }, [])

  const stopSpeaking = useCallback(() => {
    if (speakTimerRef.current !== null) {
      window.clearTimeout(speakTimerRef.current)
      speakTimerRef.current = null
    }
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel()
    }
    setState((s) => (s === 'speaking' ? 'idle' : s))
  }, [])

  const toggleMute = useCallback(() => {
    setMuted((m) => {
      if (!m) stopSpeaking()
      return !m
    })
  }, [stopSpeaking])

  const announceAlert = useCallback((text: string) => {
    if (mutedRef.current) return
    const now = Date.now()
    if (now - lastAlertAtRef.current < 10_000) return // cooldown anti-spam
    lastAlertAtRef.current = now
    speak(text)
  }, [speak])

  const stopListening = useCallback(() => {
    stopAnalyser()
    recRef.current?.stop()
    if (mediaRef.current && mediaRef.current.state !== 'inactive') mediaRef.current.stop()
    setState((s) => (s === 'listening' ? 'idle' : s))
  }, [stopAnalyser])

  useEffect(() => () => {
    stopAnalyser()
    if (speakTimerRef.current !== null) window.clearTimeout(speakTimerRef.current)
    recRef.current?.abort?.()
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) window.speechSynthesis.cancel()
  }, [stopAnalyser])

  return {
    state, setState, transcript, setTranscript, lang, setLang,
    muted, inputLevel, startAnalyser, stopAnalyser,
    toggleMute, speak, stopSpeaking, announceAlert, stopListening,
    recRef, mediaRef, handlersRef, langRef, mutedRef,
  }
}
