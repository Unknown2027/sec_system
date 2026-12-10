import { useCallback, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { sessionFromToken } from '../api/client'
import type { SessionIdentity } from '../api/client'
import { SessionCtx, SIM_IDENTITY } from './sessionContext'
import type { DataMode, SessionState } from './sessionContext'

const LS_KEY = 'fcf-dashboard-jwt'
const LS_MODE = 'fcf-dashboard-mode'

export function SessionProvider({ children }: { children: ReactNode }) {
  const [identity, setIdentity] = useState<SessionIdentity | null>(() => {
    try {
      const raw = localStorage.getItem(LS_KEY)
      return raw ? sessionFromToken(raw) : null
    } catch {
      return null
    }
  })
  const [mode, setModeState] = useState<DataMode>(() => {
    const raw = localStorage.getItem(LS_MODE)
    return raw === 'simulation' ? 'simulation' : 'real'
  })

  const login = useCallback((token: string) => {
    const id = sessionFromToken(token)
    localStorage.setItem(LS_KEY, id.token)
    setIdentity(id)
    setModeState('real')
    localStorage.setItem(LS_MODE, 'real')
  }, [])

  const loginSimulation = useCallback(() => {
    setIdentity(SIM_IDENTITY)
    setModeState('simulation')
    localStorage.setItem(LS_MODE, 'simulation')
  }, [])

  const logout = useCallback(() => {
    setIdentity(null)
    localStorage.removeItem(LS_KEY)
  }, [])

  const setMode = useCallback((m: DataMode) => {
    setModeState(m)
    localStorage.setItem(LS_MODE, m)
    if (m === 'simulation') {
      setIdentity((prev) => prev ?? SIM_IDENTITY)
    }
  }, [])

  const value = useMemo<SessionState>(
    () => ({ identity, mode, login, loginSimulation, logout, setMode }),
    [identity, mode, login, loginSimulation, logout, setMode],
  )
  return <SessionCtx.Provider value={value}>{children}</SessionCtx.Provider>
}
