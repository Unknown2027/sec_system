/**
 * Deriva o "humor" global da cena a partir do estado real:
 *   alerta > a carregar > voz (v-listen/v-proc/v-speak) > offline (erro) > normal
 * Escreve `data-mood` e `data-mode` no <body> (CSS vars em theme.css) e
 * devolve o humor para olho/chão consumirem. Mudanças suaves: o consumidor
 * interpola cores; aqui só muda o alvo.
 *
 * Fontes (nada inventado):
 *  - alerta: erro publicado na sceneStore OU API offline (healthOk=false em REAL)
 *  - a carregar: prop `loading` do ecrã ativo (Layout recebe via prop opcional)
 *  - voz: voiceUiStore (Prompt 13)
 *  - offline: healthOk === false em modo REAL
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

export function useSystemMood(inputs: MoodInputs = {}): { mood: SystemMood } {
  const { mode } = useSession()
  const scene = useScene()
  const voice = useVoiceUi()
  const { loading = false, healthOk = null } = inputs

  const mood = useMemo<SystemMood>(() => {
    const hasSceneError = scene.toasts.some((t) => t.tone === 'danger')
    const offline = mode === 'real' && healthOk === false
    // 1) alerta / erro
    if (hasSceneError || offline) return 'error'
    // 2) a carregar
    if (loading) return 'loading'
    // 3) voz
    if (voice.state === 'listen') return 'v-listen'
    if (voice.state === 'proc') return 'v-proc'
    if (voice.state === 'speak') return 'v-speak'
    // 4) normal linha de base
    return 'normal'
  }, [scene.toasts, mode, healthOk, loading, voice.state])

  useEffect(() => {
    const body = document.body
    body.dataset.mood = mood
    body.dataset.mode = mode
    return () => {
      delete body.dataset.mood
    }
  }, [mood, mode])

  return { mood }
}
