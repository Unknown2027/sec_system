/**
 * Layout "Sentinela" — cenário surreal (céus, sol no horizonte, chão de ondas
 * fullscreen, olho em cápsula) com cabeçalho único (.fcf-bar), painel único
 * centrado (.fcf-panel), popovers Voz/Debug (.fcf-pop) e barra inferior (.fcf-dock).
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { useSession } from '../session/sessionContext'
import { SECTIONS } from './sections'
import type { SectionId } from './sections'
import { VoiceDock } from '../features/voice/VoiceDock'
import { LivingEye } from './scene/LivingEye'
import { WaveFloor } from './scene/WaveFloor'
import { SkyLayers } from './scene/SkyLayers'
import { TabDock } from './ui/TabDock'
import { StatusChip } from './ui/StatusChip'
import { ModeSwitch } from './ui/ModeSwitch'
import { ToastStack } from './ui/Toast'
import { HelpCard } from './ui/HelpCard'
import { VoicePanel } from '../features/voice-ui/VoicePanel'
import { VoiceSubtitles } from '../features/voice-ui/VoiceSubtitles'
import { DraftBanner } from '../features/voice-ui/DraftBanner'
import { usePointer } from '../hooks/usePointer'
import { useSystemMood } from '../hooks/useSystemMood'
import { useKeyboardShortcuts } from '../hooks/useKeyboardShortcuts'
import { useReducedMotion } from '../hooks/useReducedMotion'
import { useScene, sceneStore } from '../hooks/sceneStore'
import { useVoiceUi, voiceUiStore } from '../features/voice-ui/voiceUiStore'
import { FX } from '../config/fx'

export function Layout({
  section,
  onSection,
  healthOk,
  children,
  voiceEnabled = false,
  ttsAlerts = false,
  onVoiceDraft,
  onTtsAlertsChange,
  loadingScreens,
}: {
  section: SectionId
  onSection: (s: SectionId) => void
  healthOk: boolean | null
  children: ReactNode
  voiceEnabled?: boolean
  ttsAlerts?: boolean
  onVoiceDraft?: (draft: Record<string, unknown>) => void
  onTtsAlertsChange?: (enabled: boolean) => void
  loadingScreens?: Partial<Record<SectionId, boolean>>
}) {
  const { identity, mode, logout, setMode } = useSession()
  const eyeRef = useRef<HTMLDivElement | null>(null)
  const pointerRef = usePointer(eyeRef)
  const reduced = useReducedMotion()
  const scene = useScene()
  const voice = useVoiceUi()
  const [blinkSignal, setBlinkSignal] = useState(0)
  const [confirmReal, setConfirmReal] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)
  const [voiceOpen, setVoiceOpen] = useState(false)
  const [debugOpen, setDebugOpen] = useState(false)
  const [briefingText, setBriefingText] = useState<string | null>(null)
  const briefingTimerRef = useRef<number | null>(null)
  const briefingCadenceRef = useRef<number | null>(null)
  const briefingPulseRef = useRef(0)
  const mainRef = useRef<HTMLElement | null>(null)
  const shellRef = useRef<HTMLDivElement | null>(null)
  const prevSectionRef = useRef<SectionId>(section)

  const [eventLoading, setEventLoading] = useState<Partial<Record<SectionId, boolean>>>({})
  useEffect(() => {
    const onLoading = (e: Event) => {
      const d = (e as CustomEvent<{ screen?: string; loading?: boolean }>).detail
      if (d?.screen) {
        setEventLoading((prev) => ({ ...prev, [d.screen as SectionId]: Boolean(d.loading) }))
      }
    }
    window.addEventListener('dream-loading', onLoading)
    return () => window.removeEventListener('dream-loading', onLoading)
  }, [])
  const loading = Boolean(loadingScreens?.[section] ?? eventLoading[section])
  const { mood: systemMood } = useSystemMood({ loading, healthOk })
  const mood = briefingText ? 'v-speak' : systemMood

  const sim = mode === 'simulation'
  const activeSection = SECTIONS.find((s) => s.id === section)

  useEffect(() => {
    if (prevSectionRef.current !== section) {
      const from = prevSectionRef.current
      prevSectionRef.current = section
      window.dispatchEvent(new CustomEvent('dream-tunnel', { detail: { from, to: section, durationMs: 560 } }))
    }
  }, [section])

  useEffect(() => {
    const t = window.setTimeout(() => setBlinkSignal((n) => n + 1), 0)
    return () => window.clearTimeout(t)
  }, [section, mode])

  const handleMode = useCallback(
    (m: 'real' | 'simulation') => {
      if (m === 'real' && mode !== 'real') {
        setConfirmReal(true)
        return
      }
      setMode(m)
    },
    [mode, setMode],
  )

  const reload = useCallback(() => {
    setReloadTick((n) => n + 1)
    mainRef.current?.querySelectorAll<HTMLButtonElement>('button').forEach((b) => {
      if (/^Recarregar|Atualizar/i.test(b.textContent ?? '')) b.click()
    })
  }, [])

  useKeyboardShortcuts({
    onSection,
    onReload: reload,
    onToggleMode: () => handleMode(mode === 'real' ? 'simulation' : 'real'),
  })

  useEffect(() => {
    voiceUiStore.setEnabled(voiceEnabled && !sim)
    voiceUiStore.setAlertsEnabled(Boolean(voiceEnabled && ttsAlerts))
  }, [voiceEnabled, ttsAlerts, sim])

  useEffect(() => {
    const onLight = (e: Event) => {
      const d = (e as CustomEvent<{ fps: number }>).detail
      sceneStore.setFps(d?.fps ?? 0, true)
    }
    window.addEventListener('dream-lightmode', onLight)
    return () => window.removeEventListener('dream-lightmode', onLight)
  }, [])

  // Parallax do olho com CSS vars --px / --py usadas por .fcf-cap
  useEffect(() => {
    if (reduced || !FX.parallax.enabled) return
    let raf = 0
    const loop = () => {
      raf = window.requestAnimationFrame(loop)
      const p = pointerRef.current
      const root = shellRef.current
      if (root) {
        root.style.setProperty('--px', p.nx.toFixed(3))
        root.style.setProperty('--py', p.ny.toFixed(3))
      }
    }
    raf = window.requestAnimationFrame(loop)
    return () => window.cancelAnimationFrame(raf)
  }, [pointerRef, reduced])

  const stopBriefing = useCallback(() => {
    if (briefingTimerRef.current !== null) {
      window.clearTimeout(briefingTimerRef.current)
      briefingTimerRef.current = null
    }
    if (briefingCadenceRef.current !== null) {
      window.clearInterval(briefingCadenceRef.current)
      briefingCadenceRef.current = null
    }
    briefingPulseRef.current = 0
    voiceUiStore.setBriefing(false, 0)
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      try {
        window.speechSynthesis.cancel()
      } catch {
        /* ignore */
      }
    }
    setBriefingText(null)
  }, [])

  const speakBriefing = useCallback(() => {
    if (briefingText) {
      stopBriefing()
      return
    }
    if (!identity) return
    const apiLabel = healthOk === true ? 'API online' : healthOk === false ? 'API offline' : 'estado da API em verificação'
    const modeLabel = sim ? 'modo simulação sem ligação ao Control Plane real' : `modo real para o tenant ${identity.clientId}`
    const secLabel = activeSection?.label ?? 'Visão Geral'
    const errCount = scene.debugLines.length
    const text = `Sentinela em vigília. ${apiLabel}, ${modeLabel}. Secção ativa: ${secLabel}. ${
      errCount > 0 ? `${errCount} alerta registado no log de depuração.` : 'Sem erros registados nesta sessão.'
    }`
    setBriefingText(text)
    voiceUiStore.setBriefing(true, 0.45)

    const t0 = performance.now()
    briefingCadenceRef.current = window.setInterval(() => {
      const elapsed = performance.now() - t0
      const syllable = 0.34 + 0.34 * Math.abs(Math.sin(elapsed * 0.011)) + 0.14 * Math.sin(elapsed * 0.023)
      const amp = Math.min(1, syllable + briefingPulseRef.current)
      briefingPulseRef.current *= 0.68
      voiceUiStore.setBriefing(true, amp)
    }, 65)

    const finishAfter = (ms: number) => {
      briefingTimerRef.current = window.setTimeout(() => {
        stopBriefing()
      }, ms)
    }

    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      try {
        window.speechSynthesis.cancel()
        const u = new SpeechSynthesisUtterance(text)
        u.lang = voice.language
        u.onboundary = () => {
          briefingPulseRef.current = 0.28
        }
        u.onend = () => stopBriefing()
        u.onerror = () => finishAfter(4500)
        window.speechSynthesis.speak(u)
        finishAfter(12000)
        return
      } catch {
        /* fallback visual */
      }
    }
    finishAfter(5500)
  }, [activeSection?.label, briefingText, healthOk, identity, scene.debugLines.length, sim, stopBriefing, voice.language])

  useEffect(() => () => stopBriefing(), [stopBriefing])

  if (!identity) return null

  const sentinelLabel =
    mood === 'error'
      ? 'ALERTA NO CONTROL PLANE · VER DEBUG'
      : voice.state === 'listen'
        ? 'OUVINDO · SOLTE PARA ENVIAR'
        : voice.state === 'proc'
          ? 'PROCESSANDO COMANDO…'
          : voice.state === 'speak' || briefingText
            ? 'SENTINELA A FALAR…'
            : 'SENTINELA EM VIGÍLIA · CLIQUE PARA FALAR'

  return (
    <div ref={shellRef} className="relative min-h-screen">
      <SkyLayers mode={mode} />
      <WaveFloor mood={mood} mode={mode} pointerRef={pointerRef} className="fcf-canvas" />

      <ToastStack />

      <div className="fcf-shell">
        <header className="fcf-bar">
          <div className="fcf-logo" aria-hidden="true">F</div>
          <div className="min-w-0">
            <p className="text-sm font-bold leading-tight text-[var(--fcf-ink)]">FCF · Centro de Comando SOC</p>
            <p className="fcf-meta truncate">
              tenant {identity.clientId} · {identity.subject} ({identity.role}){identity.mfa ? ' · MFA' : ''}
            </p>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <StatusChip health={healthOk} />
            <ModeSwitch mode={mode} onMode={handleMode} />
            <button
              type="button"
              onClick={() => {
                setVoiceOpen((v) => !v)
                setDebugOpen(false)
              }}
              aria-expanded={voiceOpen}
              className="fcf-pill"
            >
              Voz
            </button>
            <button
              type="button"
              onClick={() => {
                setDebugOpen((v) => !v)
                setVoiceOpen(false)
              }}
              aria-expanded={debugOpen}
              className="fcf-pill"
            >
              Debug
            </button>
            <button type="button" onClick={logout} className="fcf-pill">
              Terminar sessão
            </button>
          </div>
        </header>

        <section className="fcf-hero" aria-label="Sentinela">
          <LivingEye mood={mood} mode={mode} pointerRef={pointerRef} eyeRef={eyeRef} blinkSignal={blinkSignal} />
          <div className="flex flex-wrap items-center justify-center gap-2.5">
            <button
              type="button"
              className="fcf-sentinel"
              onClick={() => {
                if (voiceEnabled && !sim) {
                  if (voice.state === 'listen') {
                    window.dispatchEvent(new CustomEvent('dream-voice-ptt', { detail: { phase: 'stop' } }))
                  } else {
                    window.dispatchEvent(new CustomEvent('dream-voice-ptt', { detail: { phase: 'start' } }))
                  }
                } else {
                  setVoiceOpen((v) => !v)
                }
              }}
            >
              <span className="fcf-dot" aria-hidden="true" />
              {sentinelLabel}
              {(voice.state === 'listen' || voice.state === 'speak' || Boolean(briefingText)) ? (
                <span className="fcf-voice-bars" aria-hidden="true">
                  <span /><span /><span /><span /><span />
                </span>
              ) : null}
            </button>
            <button
              type="button"
              className="fcf-ghost-amber"
              onClick={speakBriefing}
            >
              {briefingText ? 'Parar Briefing' : 'Ouvir Briefing'}
            </button>
          </div>
        </section>

        <main
          ref={mainRef}
          key={`${section}-${reloadTick}`}
          data-compact={sim && section === 'overview' ? 'true' : undefined}
          className="fcf-panel dream-tab-enter"
        >
          <div className="fcf-panel-head">
            <div>
              <p className="fcf-panel-title">{activeSection?.label ?? 'FCF · Centro de Comando SOC'}</p>
              <p className="fcf-sub">
                {sim
                  ? 'Em modo SIMULAÇÃO não há ligação à API real.'
                  : activeSection?.hint ?? 'Control Plane /api/v1'}
              </p>
            </div>
            <div className="fcf-actions">
              <button
                type="button"
                onClick={reload}
                aria-label="Recarregar"
                title="Atualizar indicadores / Recarregar (tecla R)"
                className="fcf-icon-btn"
              >
                <svg className="h-4 w-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                  <path d="M21 12a9 9 0 1 1-2.64-6.36" />
                  <polyline points="21 3 21 9 15 9" />
                </svg>
              </button>
            </div>
          </div>

          {voice.draft && voice.draft.screenHint === section ? (
            <div className="mt-4">
              <DraftBanner
                draft={voice.draft}
                onReview={() => {
                  mainRef.current?.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'center' })
                  mainRef.current?.querySelector<HTMLElement>('input, select, textarea, button')?.focus()
                }}
              />
            </div>
          ) : null}

          <div className="mt-4">{children}</div>
        </main>
      </div>

      {/* Popover de Voz */}
      <div className="fcf-pop fcf-pop--voice" hidden={!voiceOpen}>
        <VoicePanel
          onToggleMute={() => window.dispatchEvent(new CustomEvent('dream-voice-toggle-mute'))}
          onToggleAlerts={() => {
            const next = !voice.alertsEnabled
            voiceUiStore.setAlertsEnabled(next)
            onTtsAlertsChange?.(next)
          }}
          onLanguageChange={(lang) => window.dispatchEvent(new CustomEvent('dream-voice-lang', { detail: { lang } }))}
          onExampleCommand={(cmd) => window.dispatchEvent(new CustomEvent('dream-voice-command', { detail: { text: cmd } }))}
        />
      </div>

      {/* Popover de Debug & Ações Rápidas */}
      <div className="fcf-pop fcf-pop--debug" hidden={!debugOpen}>
        <div className="flex items-center justify-between gap-2">
          <h2 className="text-sm font-bold text-slate-100">Consola Debug</h2>
          <button type="button" onClick={() => setDebugOpen(false)} className="fcf-link" aria-label="Fechar debug">
            Fechar
          </button>
        </div>
        <p className="mt-1 text-xs text-[var(--fcf-mut)]">Erros reais do Control Plane e últimos indicadores.</p>
        <div className="mt-2 max-h-44 overflow-auto rounded-xl border border-white/15 bg-black/50 p-2 font-mono text-[11px] leading-relaxed text-slate-300">
          {scene.debugLines.length ? (
            scene.debugLines.map((l, i) => <p key={i} className="break-words">{l}</p>)
          ) : (
            <p className="text-slate-500">Sem erros registados nesta sessão.</p>
          )}
          <p className="mt-1 text-slate-500">mood={mood} · fps={scene.fps || '—'}{scene.lightMode ? ' · modo leve' : ''}</p>
        </div>

        <div className="mt-3 border-t border-white/10 pt-3">
          <p className="text-xs font-bold text-slate-200">Ações Rápidas</p>
          <div className="mt-2 flex flex-wrap gap-2">
            <button type="button" onClick={reload} className="fcf-btn fcf-btn--primary">
              Atualizar indicadores
            </button>
            <button type="button" onClick={reload} className="fcf-btn fcf-btn--ghost">
              Recarregar
            </button>
          </div>
          <p className="mt-2 text-[11px] text-[var(--fcf-mut)]">
            Atalhos: <kbd className="rounded bg-white/15 px-1 font-mono">1</kbd>–<kbd className="rounded bg-white/15 px-1 font-mono">7</kbd> abas ·{' '}
            <kbd className="rounded bg-white/15 px-1 font-mono">R</kbd> recarregar ·{' '}
            <kbd className="rounded bg-white/15 px-1 font-mono">M</kbd> modo
          </p>
        </div>
      </div>

      {/* Modal de confirmação para modo REAL */}
      <div className="fcf-modal" hidden={!confirmReal} role="alertdialog" aria-label="Confirmar modo REAL">
        <div>
          <p className="font-semibold text-[var(--fcf-ink)]">
            Passar para o modo REAL liga ao Control Plane e consulta dados reais do tenant. Confirmas?
          </p>
          <div className="mt-4 flex justify-end gap-2">
            <button type="button" onClick={() => setConfirmReal(false)} className="fcf-btn fcf-btn--ghost">
              Cancelar
            </button>
            <button
              type="button"
              onClick={() => {
                setConfirmReal(false)
                setMode('real')
              }}
              className="fcf-btn fcf-btn--primary"
            >
              Sim, modo REAL
            </button>
          </div>
        </div>
      </div>

      <VoiceSubtitles briefingText={briefingText} />

      <div className="sr-only" aria-hidden="true">
        <VoiceDock enabled={voiceEnabled} ttsAlerts={ttsAlerts} onNavigate={onSection} onDraft={onVoiceDraft} />
      </div>

      <TabDock
        section={section}
        onSection={onSection}
        onMicStart={() => window.dispatchEvent(new CustomEvent('dream-voice-ptt', { detail: { phase: 'start' } }))}
        onMicStop={() => window.dispatchEvent(new CustomEvent('dream-voice-ptt', { detail: { phase: 'stop' } }))}
      />
      <HelpCard />
    </div>
  )
}
