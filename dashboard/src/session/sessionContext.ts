import { createContext, useContext } from 'react'
import type { SessionIdentity } from '../api/client'

export type DataMode = 'real' | 'simulation'

export interface SessionState {
  identity: SessionIdentity | null
  mode: DataMode
  /** false enquanto tenta restaurar a sessão por cookie (GET /auth/session). */
  booting: boolean
  /** Troca o access token do IdP por sessão cookie (sem guardar o JWT). */
  loginComToken: (accessToken: string) => Promise<void>
  loginSimulation: () => void
  logout: () => void
  setMode: (m: DataMode) => void
}

export const SessionCtx = createContext<SessionState | null>(null)

/** Identidade sintética usada APENAS em modo Simulação (nunca enviada à API real). */
export const SIM_IDENTITY: SessionIdentity = {
  token: '',
  subject: 'sim-operator',
  clientId: 'simulation-tenant',
  role: 'admin',
  mfa: true,
}

export function useSession(): SessionState {
  const ctx = useContext(SessionCtx)
  if (!ctx) throw new Error('useSession fora de SessionProvider')
  return ctx
}
