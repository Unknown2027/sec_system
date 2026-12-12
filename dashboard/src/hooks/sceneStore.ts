/**
 * Store visual da cena: erros do Control Plane (toasts + debug), eventos
 * para o chão (picos de frequência) e modo "leve" por FPS baixo.
 *
 * Consumido por: Toast (canto superior esquerdo), WaveFloor (picos),
 * useSystemMood (humor erro/alerta) e Layout (linhas de debug).
 * Não faz rede — os ecrãs existentes publicam aqui via `publishSceneError`.
 */
import { useSyncExternalStore } from 'react'

export type SceneTone = 'danger' | 'warn' | 'info' | 'ok'

export interface SceneToast {
  id: number
  tone: SceneTone
  text: string
  /** ms epoch da criação. */
  at: number
}

export interface SceneState {
  toasts: SceneToast[]
  /** Últimas linhas de erro para o cartão de Debug (mais recente primeiro). */
  debugLines: string[]
  /** Contador de incidentes reais — cada incremento é um pico no chão. */
  incidentPulse: number
  /** true quando o FPS caiu de forma sustentada (modo leve). */
  lightMode: boolean
  /** Último FPS medido (0 = desconhecido). */
  fps: number
}

let state: SceneState = { toasts: [], debugLines: [], incidentPulse: 0, lightMode: false, fps: 0 }
const listeners = new Set<() => void>()
let toastSeq = 0

function emit() {
  for (const l of listeners) l()
}

function set(partial: Partial<SceneState>) {
  state = { ...state, ...partial }
  emit()
}

function subscribe(fn: () => void): () => void {
  listeners.add(fn)
  return () => {
    listeners.delete(fn)
  }
}

function getSnapshot(): SceneState {
  return state
}

export function useScene(): SceneState {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
}

const MAX_TOASTS = 4
const MAX_DEBUG_LINES = 30

export const sceneStore = {
  /** Publica um erro/notice: toast animado + linha no Debug. */
  publish(tone: SceneTone, text: string) {
    const clean = text.trim()
    if (!clean) return
    const toast: SceneToast = { id: ++toastSeq, tone, text: clean, at: Date.now() }
    const now = new Date()
    const stamp = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}:${String(now.getSeconds()).padStart(2, '0')}`
    set({
      toasts: [toast, ...state.toasts].slice(0, MAX_TOASTS),
      debugLines: [`[${stamp}] ${clean}`, ...state.debugLines].slice(0, MAX_DEBUG_LINES),
    })
    window.setTimeout(() => {
      set({ toasts: state.toasts.filter((t) => t.id !== toast.id) })
    }, 7000)
  },
  dismissToast(id: number) {
    set({ toasts: state.toasts.filter((t) => t.id !== id) })
  },
  /** Picos de frequência no chão quando há incidentes/eventos reais. */
  pulseIncident() {
    set({ incidentPulse: state.incidentPulse + 1 })
  },
  /** WaveFloor publica FPS; abaixo do limiar por tempo sustentado ativa o leve. */
  setFps(fps: number, lightMode: boolean) {
    if (state.fps === fps && state.lightMode === lightMode) return
    set({ fps, lightMode })
  },
  reset() {
    state = { toasts: [], debugLines: [], incidentPulse: 0, lightMode: false, fps: 0 }
    emit()
  },
  getSnapshot,
}
