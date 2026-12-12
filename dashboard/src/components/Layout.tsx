/**
 * Layout "Olho Onírico" — cenário surreal (céus, olho vivo, chão de ondas)
 * com a interface real do SOC por cima:
 *  - cabeçalho: logo "F", título, tenant/utilizador/MFA, chip API,
 *    alternador REAL/SIMULAÇÃO, Terminar sessão (ligação real à sessão);
 *  - centro: olho + cartão central da secção ativa (fade ao mudar de aba);
 *  - esquerda/direita: Ações Rápidas (≤1200px em fluxo?) e Debug (3 cartões
 *    flutuantes inclinados); quando não há dados: "Sem dados reais";
 *  - baixo: TabDock em pílula com microfone de voz;
 *  - canto superior direito: VoicePanel (Prompt 13 real alimenta o store);
 *  - toasts no canto superior esquerdo.
 *
 * Mantém TODA a lógica existente: autenticação/JWT, tenant, REAL vs
 * SIMULAÇÃO, /api, erros do Control Plane (também no Debug), VoiceDock
 * (Prompt 13) continua a ser o dono de STT/TTS — esta camada só o reflete.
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
import { FloatingCard } from './ui/FloatingCard'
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
  /** Toggle de "alertas falados" — dono real é App/VoiceDock (feature flags). */
  onTtsAlertsChange?: (enabled: boolean) => void
  /** Quais ecrãs estão a carregar (para o humor "a carregar"). */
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
  const mainRef = useRef<HTMLDivElement | null>(null)

  // Loading: prop opcional OU eventos 'dream-loading' publicados pelos ecrãs ativos.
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
  const { mood } = useSystemMood({ loading, healthOk })

  const sim = mode === 'simulation'
  const activeSection = SECTIONS.find((s) => s.id === section)

  // Pisca ao mudar de secção/modo.
  useEffect(() => {
    setBlinkSignal((n) => n + 1)
  }, [section, mode])

  // Alternar para REAL pede confirmação.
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

  // Prompt 13 → store visual: reflete enabled/mute/estado transiente.
  // (VoiceDock mantém o comportamento; aqui só espelhamos para os efeitos.)
  useEffect(() => {
    voiceUiStore.setEnabled(voiceEnabled && !sim)
    voiceUiStore.setAlertsEnabled(Boolean(voiceEnabled && ttsAlerts))
  }, [voiceEnabled, ttsAlerts, sim])

  // Modo leve (FPS) publicado pelo WaveFloor.
  useEffect(() => {
    const onLight = (e: Event) => {
      const d = (e as CustomEvent<{ fps: number }>).detail
      sceneStore.setFps(d?.fps ?? 0, true)
    }
    window.addEventListener('dream-lightmode', onLight)
    return () => window.removeEventListener('dream-lightmode', onLight)
  }, [])

  // Parallax com rAF (olho vs cartões em sentidos opostos), via CSS vars.
  const parallaxRef = useRef<HTMLDivElement | null>(null)
  useEffect(() => {
    if (reduced || !FX.parallax.enabled) return
    let raf = 0
    const loop = () => {
      raf = window.requestAnimationFrame(loop)
      const p = pointerRef.current
      const root = parallaxRef.current
      if (root) {
        const ex = p.nx * FX.parallax.eyeMaxPx
        const ey = p.ny * FX.parallax.eyeMaxPx * 0.5
        root.style.setProperty('--dream-eye-x', `${ex.toFixed(1)}px`)
        root.style.setProperty('--dream-eye-y', `${ey.toFixed(1)}px`)
        const cxp = -p.nx * FX.parallax.cardsMaxPx
        const cyp = -p.ny * FX.parallax.cardsMaxPx * 0.5
        root.style.setProperty('--dream-cards-x', `${cxp.toFixed(1)}px`)
        root.style.setProperty('--dream-cards-y', `${cyp.toFixed(1)}px`)
      }
    }
    raf = window.requestAnimationFrame(loop)
    return () => window.cancelAnimationFrame(raf)

  }, [pointerRef, reduced])

  if (!identity) return null
  const quickActionsText = sim
    ? 'Em modo SIMULAÇÃO os indicadores reais não são consultados. Muda para REAL quando quiseres ligar ao Control Plane.'
    : 'Usa "Atualizar indicadores" / "Recarregar" no ecrã ativo para forçar novas chamadas à API.'

  return (
    <div ref={parallaxRef} className="relative min-h-screen text-slate-100">
      <SkyLayers mode={mode} />
      <div className="pointer-events-none fixed inset-x-0 bottom-0 -z-0 h-[42vh] min-h-[240px]">
        <WaveFloor mood={mood} mode={mode} pointerRef={pointerRef} className="h-full w-full" />
      </div>

      <ToastStack />

      <header className="relative z-20 px-4 pt-4">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-3">
          <div className="flex items-center gap-3">
            <div
              className="flex h-10 w-10 items-center justify-center rounded-2xl font-black text-[#12062b] shadow-lg"
              style={{ background: 'var(--accent)' }}
              aria-hidden="true"
            >
              F
            </div>
            <div>
              <p className="text-sm font-black leading-tight text-slate-50">FCF · Centro de Comando SOC</p>
              <p className="text-[11px] text-slate-300">
                tenant <span className="font-mono text-slate-100">{identity.clientId}</span>
                {' · '}{identity.subject} ({identity.role}){identity.mfa ? ' · MFA' : ''}
              </p>
            </div>
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <StatusChip health={healthOk} />
            <ModeSwitch mode={mode} onMode={handleMode} />
            <button
              type="button"
              onClick={logout}
              className="dream-focus rounded-full border border-white/25 bg-black/30 px-3 py-1.5 text-xs font-bold text-slate-100 backdrop-blur hover:border-rose-300/60"
            >
              Terminar sessão
            </button>
          </div>
        </div>
        {confirmReal ? (
          <div role="alertdialog" aria-label="Confirmar modo REAL" className="dream-card mx-auto mt-3 flex max-w-7xl flex-wrap items-center gap-3 px-4 py-3">
            <p className="text-sm font-semibold text-slate-100">
              Passar para o modo REAL liga ao Control Plane e consulta dados reais do tenant. Confirmas?
            </p>
            <span className="ml-auto flex gap-2">
              <button type="button" onClick={() => { setConfirmReal(false); setMode('real') }} className="dream-focus rounded-lg bg-teal-300 px-3 py-1.5 text-xs font-bold text-[#041321]">
                Sim, modo REAL
              </button>
              <button type="button" onClick={() => setConfirmReal(false)} className="dream-focus rounded-lg border border-white/30 px-3 py-1.5 text-xs font-bold text-slate-100">
                Cancelar
              </button>
            </span>
          </div>
        ) : null}
      </header>

      <div className="relative z-20 mx-auto max-w-7xl px-4 pt-3 lg:absolute lg:right-4 lg:top-20 lg:w-[300px] lg:px-0 lg:pt-0">
        <VoicePanel
          onToggleMute={() => {
            // O mute real vive no hook Prompt 13 (TTS) — VoiceDock ouve o evento.
            window.dispatchEvent(new CustomEvent('dream-voice-toggle-mute'))
          }}
          onToggleAlerts={() => {
            const next = !voice.alertsEnabled
            voiceUiStore.setAlertsEnabled(next)
            onTtsAlertsChange?.(next)
          }}
          onLanguageChange={(lang) =>
            window.dispatchEvent(new CustomEvent('dream-voice-lang', { detail: { lang } }))
          }
          onExampleCommand={(cmd) =>
            window.dispatchEvent(new CustomEvent('dream-voice-command', { detail: { text: cmd } }))
          }
        />
      </div>


      <main className="relative z-10 mx-auto max-w-7xl px-4 pb-32 pt-2">
        <div
          className="mx-auto w-[min(92vw,620px)]"
          style={{
            transform: reduced ? undefined : 'translate(var(--dream-eye-x,0px), var(--dream-eye-y,0px))',
            transition: 'transform 120ms linear',
          }}
        >
          <LivingEye mood={mood} mode={mode} pointerRef={pointerRef} eyeRef={eyeRef} blinkSignal={blinkSignal} />
        </div>

        <div
          className="mt-2 grid gap-4 lg:grid-cols-[minmax(220px,300px)_1fr_minmax(220px,300px)]"
          style={{
            transform: reduced ? undefined : 'translate(var(--dream-cards-x,0px), var(--dream-cards-y,0px))',
            transition: 'transform 140ms linear',
          }}
        >
          <FloatingCard tilt={-3} variant="left" title={<span className="text-sm font-bold text-slate-100">Ações Rápidas</span>}>
            <p className="text-xs leading-relaxed text-slate-300">{quickActionsText}</p>
            <div className="mt-3 flex flex-wrap gap-2">
              <button type="button" onClick={reload} className="dream-focus rounded-lg bg-[var(--accent)] px-3 py-1.5 text-xs font-bold text-[#12062b]">
                Atualizar indicadores
              </button>
              <button type="button" onClick={reload} className="dream-focus rounded-lg border border-white/30 bg-white/10 px-3 py-1.5 text-xs font-bold text-slate-100">
                Recarregar
              </button>
            </div>
            <p className="mt-3 text-[11px] text-slate-400">
              Atalhos: <kbd className="rounded bg-white/15 px-1 font-mono">1</kbd>–<kbd className="rounded bg-white/15 px-1 font-mono">7</kbd> abas ·{' '}
              <kbd className="rounded bg-white/15 px-1 font-mono">R</kbd> recarregar ·{' '}
              <kbd className="rounded bg-white/15 px-1 font-mono">M</kbd> modo
            </p>
          </FloatingCard>

          <div ref={mainRef} key={`${section}-${reloadTick}`} className="dream-tab-enter">
            <FloatingCard tilt={0} variant="center">
              <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                <p className="text-lg font-black text-slate-50">{activeSection?.label ?? 'FCF · Centro de Comando SOC'}</p>
                {sim ? (
                  <span className="rounded-full border border-amber-300/60 bg-amber-400/15 px-2 py-0.5 text-[11px] font-bold text-amber-100">SIMULAÇÃO · dry_run</span>
                ) : (
                  <span className="rounded-full border border-teal-300/50 bg-teal-400/10 px-2 py-0.5 text-[11px] font-bold text-teal-100">REAL</span>
                )}
              </div>
              {voice.draft && voice.draft.screenHint === section ? (
                <div className="mb-3">
                  <DraftBanner
                    draft={voice.draft}
                    onReview={() => {
                      mainRef.current?.scrollIntoView({ behavior: reduced ? 'auto' : 'smooth', block: 'center' })
                      mainRef.current?.querySelector<HTMLElement>('input, select, textarea, button')?.focus()
                    }}
                  />
                </div>
              ) : null}
              {children}
            </FloatingCard>
          </div>

          <FloatingCard tilt={3} variant="right" title={<span className="text-sm font-bold text-slate-100">Debug</span>}>
            <p className="text-xs text-slate-400">Erros reais do Control Plane e últimos indicadores.</p>
            <div className="mt-2 max-h-56 overflow-auto rounded-xl border border-white/15 bg-black/50 p-2 font-mono text-[11px] leading-relaxed text-slate-300">
              {scene.debugLines.length ? (
                scene.debugLines.map((l, i) => <p key={i} className="break-words">{l}</p>)
              ) : (
                <p className="text-slate-500">Sem erros registados nesta sessão.</p>
              )}
              <p className="mt-1 text-slate-500">mood={mood} · fps={scene.fps || '—'}{scene.lightMode ? ' · modo leve' : ''}</p>
            </div>
            <p className="mt-2 text-[11px] text-slate-400">
              Control Plane <span className="font-mono">/api/v1</span> · sem dados fabricados em REAL.
            </p>
          </FloatingCard>
        </div>
      </main>

      <footer className="relative z-10 mx-auto max-w-7xl px-4 pb-28 text-[11px] text-slate-400">
        FCF Dashboard · consome apenas o Control Plane <span className="font-mono">/api/v1</span>. Sem dados
        fabricados em modo REAL; qualquer dado sintético é marcado SIMULAÇÃO.
      </footer>

      <VoiceSubtitles />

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

