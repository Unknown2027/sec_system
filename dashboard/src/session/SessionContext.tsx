import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { api, identityFromSession } from '../api/client'
import type { SessionIdentity } from '../api/client'
import { SessionCtx, SIM_IDENTITY } from './sessionContext'
import type { DataMode, SessionState } from './sessionContext'

// Apenas o MODO (real/simulation) é persistido. O JWT NUNCA é guardado:
// a sessão real vive no cookie HttpOnly + CSRF do servidor.
const LS_MODE = 'fcf-dashboard-mode'

export function SessionProvider({ children }: { children: ReactNode }) {
  const [identity, setIdentity] = useState<SessionIdentity | null>(null)
  const [booting, setBooting] = useState(true)
  const [mode, setModeState] = useState<DataMode>(() => {
    try {
      return localStorage.getItem(LS_MODE) === 'simulation' ? 'simulation' : 'real'
    } catch {
      return 'real'
    }
  })

  // Restaura a sessão a partir do cookie (refresh da página mantém login).
  useEffect(() => {
    let cancelled = false
    void (async () => {
      try {
        const info = await api.getSession(null)
        if (!cancelled && info?.subject) {
          setIdentity(identityFromSession(info))
          setModeState('real')
        }
      } catch {
        /* sem sessão por cookie: mostra Login */
      } finally {
        if (!cancelled) setBooting(false)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [])

  const loginComToken = useCallback(async (accessToken: string) => {
    const info = await api.createSession(accessToken.trim())
    setIdentity(identityFromSession(info))
    setModeState('real')
    try {
      localStorage.setItem(LS_MODE, 'real')
    } catch {
      /* storage indisponível: sessão continua por cookie */
    }
  }, [])

  const loginSimulation = useCallback(() => {
    setIdentity(SIM_IDENTITY)
    setModeState('simulation')
    try {
      localStorage.setItem(LS_MODE, 'simulation')
    } catch {
      /* ignore */
    }
  }, [])

  const logout = useCallback(() => {
    void api.deleteSession(null).catch(() => undefined)
    setIdentity(null)
  }, [])

  const setMode = useCallback((m: DataMode) => {
    setModeState(m)
    try {
      localStorage.setItem(LS_MODE, m)
    } catch {
      /* ignore */
    }
    if (m === 'simulation') {
      setIdentity((prev) => prev ?? SIM_IDENTITY)
    }
  }, [])

  const value = useMemo<SessionState>(
    () => ({ identity, mode, booting, loginComToken, loginSimulation, logout, setMode }),
    [identity, mode, booting, loginComToken, loginSimulation, logout, setMode],
  )
  return <SessionCtx.Provider value={value}>{children}</SessionCtx.Provider>
}
