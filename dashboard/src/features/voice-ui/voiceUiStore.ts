/**
 * Store visual do assistente de voz (camada UI — "Olho Onírico").
 *
 * Fonte única de verdade para os EFEITOS visuais da voz: botão de microfone,
 * legendas, painel, anéis do olho e equalizador do chão. A lógica real
 * (STT/TTS, endpoint /api/v1/assistant/voice-command, RBAC, audit_log,
 * feature flags, regra "a voz nunca executa ações críticas") pertence ao
 * Prompt 13 — `useVoiceAssistant` (features/voice) escreve aqui via
 * `syncFromPrompt13`; o hook antigo continua dono do comportamento.
 *
 * Sem opt-in do tenant, o estado fica 'off' e nada de voz aparece a
 * funcionar: sem pedidos extra, sem efeitos. Este store não faz rede.
 */
import { useSyncExternalStore } from 'react'

export type VoiceUiState = 'idle' | 'listen' | 'proc' | 'speak' | 'off'

export interface VoiceDraft {
  /** Texto/base do rascunho vindo do comando de voz (nunca executado). */
  text: string
  /** Campos pré-preenchidos; em falta vêm como '[A PREENCHER]'. */
  fields: Record<string, string>
  /** Ecrã de destino (SectionId) onde o banner deve aparecer. */
  screenHint?: string
  requires_manual_confirmation: true
}

export interface VoiceUiSnapshot {
  state: VoiceUiState
  /** Amplitude suavizada 0..1 (microfone/voz) — alimenta olho, anéis e chão. */
  amplitude: number
  /** Canal visual de saída para Briefing Sentinela (funciona mesmo sem STT). */
  briefingActive: boolean
  briefingAmplitude: number
  transcript: string
  responseText: string
  muted: boolean
  language: 'pt-PT' | 'pt-BR' | 'en-US'
  alertsEnabled: boolean
  lastAudit: string | null
  /** Rascunho por voz (secção 6.5); null = sem banner. */
  draft: VoiceDraft | null
  /** Último intent registado (para a linha audit_log). */
  lastIntent: string | null
}

const OFF: VoiceUiSnapshot = {
  state: 'off',
  amplitude: 0,
  briefingActive: false,
  briefingAmplitude: 0,
  transcript: '',
  responseText: '',
  muted: false,
  language: 'pt-PT',
  alertsEnabled: false,
  lastAudit: null,
  draft: null,
  lastIntent: null,
}

let snapshot: VoiceUiSnapshot = OFF
const listeners = new Set<() => void>()

function emit() {
  for (const l of listeners) l()
}

function set(partial: Partial<VoiceUiSnapshot>) {
  snapshot = { ...snapshot, ...partial }
  emit()
}


function subscribe(fn: () => void): () => void {
  listeners.add(fn)
  return () => {
    listeners.delete(fn)
  }
}

function getSnapshot(): VoiceUiSnapshot {
  return snapshot
}

/** Hook React: lê o estado visual da voz (re-render só quando muda). */
export function useVoiceUi(): VoiceUiSnapshot {
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot)
}

/** API de escrita — usada pelo hook do Prompt 13 (useVoiceAssistant) e pela UI. */
export const voiceUiStore = {
  /** 'off' sem opt-in; 'idle' ("Pronto") com opt-in. */
  setEnabled(enabled: boolean) {
    set({
      state: enabled ? (snapshot.state === 'off' ? 'idle' : snapshot.state) : 'off',
      amplitude: enabled ? snapshot.amplitude : 0,
    })
  },
  setState(state: VoiceUiState) {
    set({ state })
  },
  setAmplitude(amplitude: number) {
    const a = Math.max(0, Math.min(1, amplitude))
    if (Math.abs(a - snapshot.amplitude) < 0.005) return
    set({ amplitude: a })
  },
  setBriefing(active: boolean, amplitude = 0) {
    const a = active ? Math.max(0, Math.min(1, amplitude)) : 0
    if (snapshot.briefingActive === active && Math.abs(a - snapshot.briefingAmplitude) < 0.005) return
    set({ briefingActive: active, briefingAmplitude: a })
  },
  setTranscript(transcript: string) {
    set({ transcript })
  },
  setResponseText(responseText: string) {
    set({ responseText })
  },
  setMuted(muted: boolean) {
    set({ muted })
  },
  setLanguage(language: VoiceUiSnapshot['language']) {
    set({ language })
  },
  setAlertsEnabled(alertsEnabled: boolean) {
    set({ alertsEnabled })
  },
  setLastAudit(lastAudit: string | null, intent?: string | null) {
    set({ lastAudit, lastIntent: intent ?? snapshot.lastIntent })
  },
  setDraft(draft: VoiceDraft | null) {
    set({ draft })
  },
  clearDraft() {
    set({ draft: null })
  },
  /** Volta ao estado desligado (logout / perda de sessão). */
  reset() {
    snapshot = OFF
    emit()
  },
  getSnapshot,
}

/**
 * Ponte do Prompt 13 → UI. `useVoiceAssistant` chama isto a cada mudança
 * (estado bruto do hook → estado visual). Mapeamento:
 *   off/unavailable → off · idle/muted → idle · listening → listen
 *   processing → proc · speaking → speak
 * A amplitude vem do AnalyserNode do microfone/TTS quando o hook a expõe.
 */
export type Prompt13VoiceState =
  | 'off' | 'idle' | 'listening' | 'processing' | 'speaking' | 'muted' | 'unavailable'

export function mapPrompt13State(s: Prompt13VoiceState): VoiceUiState {
  switch (s) {
    case 'listening':
      return 'listen'
    case 'processing':
      return 'proc'
    case 'speaking':
      return 'speak'
    case 'off':
    case 'unavailable':
      return 'off'
    default:
      return 'idle'
  }
}

export function syncFromPrompt13(partial: {
  state?: Prompt13VoiceState
  transcript?: string
  responseText?: string
  muted?: boolean
  language?: VoiceUiSnapshot['language']
  amplitude?: number
  intent?: string | null
  data?: Record<string, unknown>
}) {
  const next: Partial<VoiceUiSnapshot> = {}
  if (partial.state) next.state = mapPrompt13State(partial.state)
  if (partial.transcript !== undefined) next.transcript = partial.transcript
  if (partial.responseText !== undefined) next.responseText = partial.responseText
  if (partial.muted !== undefined) next.muted = partial.muted
  if (partial.language) next.language = partial.language
  if (partial.amplitude !== undefined) {
    next.amplitude = Math.max(0, Math.min(1, partial.amplitude))
  }
  if (partial.intent !== undefined) {
    next.lastIntent = partial.intent
    next.lastAudit = `audit_log ← voice_command · intent=${partial.intent ?? ''}`
  }
  if (partial.data) {
    const d = partial.data
    if (d.requires_manual_confirmation === true) {
      const rawFields = (d.fields ?? d.draft ?? {}) as Record<string, unknown>
      const fields: Record<string, string> = {}
      for (const [k, v] of Object.entries(rawFields)) {
        fields[k] = v === undefined || v === null || v === '' ? '[A PREENCHER]' : String(v)
      }
      next.draft = {
        text: String(d.text ?? d.speech_text ?? ''),
        fields,
        screenHint: typeof d.navigate_to === 'string' ? d.navigate_to : undefined,
        requires_manual_confirmation: true,
      }
    }
  }
  set(next)
}
