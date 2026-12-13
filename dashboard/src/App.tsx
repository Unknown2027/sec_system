import { OverviewScreen } from './features/overview/OverviewScreen'
import { CounterScreen } from './features/counter/CounterScreen'
import { DeceptionScreen } from './features/deception/DeceptionScreen'
import { AgentsScreen } from './features/agents/AgentsScreen'
import { ForensicsScreen } from './features/forensics/ForensicsScreen'
import { PostureScreen } from './features/posture/PostureScreen'
import { TacticalScreen } from './features/tactical/TacticalScreen'
import { IntegrationsScreen } from './features/integrations/IntegrationsScreen'
import { OnboardingScreen } from './features/onboarding/OnboardingScreen'
import { ReportScreen } from './features/reports/ReportScreen'
import { Layout } from './components/Layout'
import { Login } from './components/Login'
import { SessionProvider } from './session/SessionContext'
import { useSession } from './session/sessionContext'
import { api } from './api/client'
import type { SectionId } from './components/sections'
import { useEffect, useState } from 'react'

function Shell() {
  const { identity, mode, booting } = useSession()
  const [section, setSection] = useState<SectionId>('overview')
  const [healthOk, setHealthOk] = useState<boolean | null>(null)
  // Prompt 13 (INV-1): opt-in de voz lido das feature flags do tenant.
  const [voiceEnabled, setVoiceEnabled] = useState(false)
  const [ttsAlerts, setTtsAlerts] = useState(false)
  const [voiceDraft, setVoiceDraft] = useState<Record<string, unknown> | null>(null)

  useEffect(() => {
    if (mode !== 'real' || !identity) return
    let cancelled = false
    void api.getFeatureFlags(identity)
      .then((f) => {
        if (cancelled) return
        setVoiceEnabled(f.voice_assistant?.enabled === true)
        setTtsAlerts(f.voice_assistant?.tts_alerts_enabled === true)
      })
      .catch(() => {
        if (!cancelled) {
          setVoiceEnabled(false)
          setTtsAlerts(false)
        }
      })
    return () => {
      cancelled = true
    }
  }, [identity, mode])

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

  if (booting) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-ink text-sm text-muted">
        A restaurar sessão…
      </div>
    )
  }

  if (!identity) return <Login />

  const effectiveVoiceEnabled = mode === 'real' && voiceEnabled
  const effectiveTtsAlerts = mode === 'real' && ttsAlerts

  return (
    <Layout
      section={section}
      onSection={setSection}
      healthOk={healthOk}
      voiceEnabled={effectiveVoiceEnabled}
      ttsAlerts={effectiveTtsAlerts}
      onTtsAlertsChange={setTtsAlerts}
      onVoiceDraft={(d) => {
        setVoiceDraft(d)
        setSection('counter')
      }}
    >
      {section === 'overview' ? <OverviewScreen /> : null}
      {section === 'posture' ? <PostureScreen /> : null}
      {section === 'deception' ? <DeceptionScreen /> : null}
      {section === 'agents' ? <AgentsScreen /> : null}
      {section === 'tactical' ? <TacticalScreen /> : null}
      {section === 'counter' ? <CounterScreen voiceDraft={voiceDraft} /> : null}
      {section === 'forensics' ? <ForensicsScreen /> : null}
      {section === 'integrations' && identity?.role === 'admin' ? <IntegrationsScreen /> : null}
      {section === 'onboarding' ? <OnboardingScreen /> : null}
      {section === 'reports' ? <ReportScreen /> : null}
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
