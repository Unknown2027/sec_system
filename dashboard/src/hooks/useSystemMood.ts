/**
 * Deriva o "humor" global da cena a partir do estado real e sincroniza os
 * data-attributes do <body> usados pelo design "Sentinela":
 *   data-mode="sim|real"
 *   data-mood="ok|load|err|v-listen|v-proc|v-speak"
 *   data-voice="idle|listen|proc|speak|off"
 *   data-online="true|false"
 */
import { useEffect, useMemo } from 'react'
import { useScene } from './sceneStore'
import { useVoiceUi } from '../features/voice-ui/voiceUiStore'
import { useSession } from '../session/sessionContext'

export type SystemMood = 'normal' | 'loading' | 'error' | 'v-listen' | 'v-proc' | 'v-speak'

export interface MoodInputs {
  /** true enquanto o ecrã ativo está a carregar dados do Control Plane. */
  loading?: boolean
  /** Estado do healthcheck periódico do Layout (null = a verificar). */
  healthOk?: boolean | null
}

const CSS_MOOD: Record<SystemMood, string> = {
  normal: 'ok',
  loading: 'load',
  error: 'err',
  'v-listen': 'v-listen',
  'v-proc': 'v-proc',
  'v-speak': 'v-speak',
}

export function useSystemMood(inputs: MoodInputs = {}): { mood: SystemMood } {
  const { mode } = useSession()
  const scene = useScene()
  const voice = useVoiceUi()
  const { loading = false, healthOk = null } = inputs

  const mood = useMemo<SystemMood>(() => {
    const hasSceneError = scene.toasts.some((t) => t.tone === 'danger')
    const offline = mode === 'real' && healthOk === false
    if (hasSceneError || offline) return 'error'
    if (loading) return 'loading'
    if (voice.state === 'listen') return 'v-listen'
    if (voice.state === 'proc') return 'v-proc'
    if (voice.state === 'speak' || voice.briefingActive) return 'v-speak'
    return 'normal'
  }, [scene.toasts, mode, healthOk, loading, voice.state, voice.briefingActive])

  const effectiveVoice = voice.briefingActive ? 'speak' : voice.state

  useEffect(() => {
    const body = document.body
    body.dataset.mode = mode === 'real' ? 'real' : 'sim'
    body.dataset.mood = CSS_MOOD[mood]
    body.dataset.voice = effectiveVoice
    body.dataset.online = String(healthOk !== false)
    return () => {
      delete body.dataset.mood
      delete body.dataset.voice
      delete body.dataset.online
    }
  }, [mood, mode, effectiveVoice, healthOk])

  return { mood }
}
