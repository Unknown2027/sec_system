import { OverviewScreen } from './features/overview/OverviewScreen'
import { CounterScreen } from './features/counter/CounterScreen'
import { DeceptionScreen } from './features/deception/DeceptionScreen'
import { ForensicsScreen } from './features/forensics/ForensicsScreen'
import { PostureScreen } from './features/posture/PostureScreen'
import { TacticalScreen } from './features/tactical/TacticalScreen'
import { Layout } from './components/Layout'
import { Login } from './components/Login'
import { SessionProvider } from './session/SessionContext'
import { useSession } from './session/sessionContext'
import { api } from './api/client'
import type { SectionId } from './components/sections'
import { useEffect, useState } from 'react'

function Shell() {
  const { identity, mode } = useSession()
  const [section, setSection] = useState<SectionId>('overview')
  const [healthOk, setHealthOk] = useState<boolean | null>(null)

  useEffect(() => {
    let cancelled = false
    const timer = window.setInterval(async () => {
      try {
        const r = await api.health(mode === 'simulation' ? null : identity)
        if (!cancelled) setHealthOk(r.status === 'ok')
      } catch {
        if (!cancelled) setHealthOk(false)
      }
    }, 15000)
    return () => {
      cancelled = true
      window.clearInterval(timer)
    }
  }, [identity, mode])

  if (!identity) return <Login />

  return (
    <Layout section={section} onSection={setSection} healthOk={healthOk}>
      {section === 'overview' ? <OverviewScreen /> : null}
      {section === 'posture' ? <PostureScreen /> : null}
      {section === 'deception' ? <DeceptionScreen /> : null}
      {section === 'tactical' ? <TacticalScreen /> : null}
      {section === 'counter' ? <CounterScreen /> : null}
      {section === 'forensics' ? <ForensicsScreen /> : null}
    </Layout>
  )
}

export default function App() {
  return (
    <SessionProvider>
      <Shell />
    </SessionProvider>
  )
}
