/**
 * TabDock — barra inferior Sentinela (.fcf-dock) com botão de microfone (.fcf-mic),
 * indicador deslizante (.fcf-tab-ind) e ícones SVG em cada aba.
 */
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react'
import { SECTIONS } from '../sections'
import type { SectionId } from '../sections'
import { VoiceMicButton } from '../../features/voice-ui/VoiceMicButton'
import { useSession } from '../../session/sessionContext'

const PRIMARY_IDS: SectionId[] = [
  'overview',
  'posture',
  'deception',
  'agents',
  'tactical',
  'counter',
  'forensics',
]

function TabIcon({ id }: { id: SectionId }) {
  switch (id) {
    case 'overview':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z" />
          <circle cx="12" cy="12" r="3" />
        </svg>
      )
    case 'posture':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z" />
        </svg>
      )
    case 'deception':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="18" cy="5" r="2.5" />
          <circle cx="6" cy="12" r="2.5" />
          <circle cx="18" cy="19" r="2.5" />
          <path d="M8.5 13.5 15.5 17.5" />
          <path d="M15.5 6.5 8.5 10.5" />
        </svg>
      )
    case 'agents':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="3" y="4" width="18" height="6" rx="2" />
          <rect x="3" y="14" width="18" height="6" rx="2" />
          <circle cx="7" cy="7" r="1" />
          <circle cx="7" cy="17" r="1" />
        </svg>
      )
    case 'tactical':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <rect x="3" y="4" width="18" height="14" rx="2" />
          <path d="M8 21h8" />
          <path d="M12 18v3" />
          <path d="m8 10 2.5 2L8 14" />
          <path d="M13 14h3" />
        </svg>
      )
    case 'counter':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="8" />
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v3M12 19v3M2 12h3M19 12h3" />
        </svg>
      )
    case 'forensics':
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="11" cy="11" r="7" />
          <path d="m20 20-3.5-3.5" />
        </svg>
      )
    default:
      return (
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="12" cy="12" r="3" />
          <path d="M12 2v3M12 19v3M4.9 4.9l2.1 2.1M17 17l2.1 2.1" />
        </svg>
      )
  }
}

const PRIMARY_TABS = SECTIONS.filter((s) => PRIMARY_IDS.includes(s.id))

export function TabDock({
  section,
  onSection,
  onMicStart,
  onMicStop,
}: {
  section: SectionId
  onSection: (s: SectionId) => void
  onMicStart?: () => void
  onMicStop?: () => void
}) {
  const { identity } = useSession()
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([])
  const [ind, setInd] = useState({ x: 0, w: 0 })
  const [moreOpen, setMoreOpen] = useState(false)

  const extraTabs = SECTIONS.filter(
    (s) => !PRIMARY_IDS.includes(s.id) && (s.id !== 'integrations' || identity?.role === 'admin'),
  )

  const measure = useCallback(() => {
    const idx = PRIMARY_TABS.findIndex((s) => s.id === section)
    const el = idx >= 0 ? itemRefs.current[idx] : null
    const next = el ? { x: el.offsetLeft, w: el.offsetWidth } : { x: 0, w: 0 }
    setInd((prev) => (prev.x === next.x && prev.w === next.w ? prev : next))
  }, [section])

  useLayoutEffect(() => {
    measure()
  }, [measure])

  useEffect(() => {
    window.addEventListener('resize', measure)
    return () => window.removeEventListener('resize', measure)
  }, [measure])

  return (
    <>
      {moreOpen ? (
        <div
          className="fcf-pop"
          style={{
            left: '50%',
            bottom: 'calc(82px + env(safe-area-inset-bottom, 0px))',
            transform: 'translateX(-50%)',
            width: 'min(340px, 92vw)',
          }}
          role="menu"
          aria-label="Mais secções do SOC"
        >
          <p className="mb-2 text-xs font-bold text-slate-200">Administração &amp; Relatórios</p>
          <div className="flex flex-col gap-1.5">
            {extraTabs.map((s) => (
              <button
                key={s.id}
                type="button"
                role="menuitem"
                onClick={() => {
                  onSection(s.id)
                  setMoreOpen(false)
                }}
                className="flex items-center justify-between rounded-xl border border-white/15 bg-white/5 px-3 py-2 text-left text-xs font-semibold hover:border-[var(--fcf-ac)]"
              >
                <span>{s.label}</span>
                {section === s.id ? <span className="fcf-tag fcf-tag--ok">ATIVO</span> : null}
              </button>
            ))}
          </div>
        </div>
      ) : null}

      <div className="fcf-dock" role="navigation" aria-label="Secções do SOC">
        <VoiceMicButton onStart={onMicStart ?? (() => undefined)} onStop={onMicStop ?? (() => undefined)} />
        <div className="relative flex items-center gap-0.5">
          <span
            aria-hidden="true"
            className="fcf-tab-ind"
            style={{ left: ind.x, width: ind.w, opacity: ind.w ? 1 : 0 }}
          />
          {PRIMARY_TABS.map((s, i) => {
            const active = section === s.id
            return (
              <button
                key={s.id}
                ref={(el) => {
                  itemRefs.current[i] = el
                }}
                type="button"
                onClick={() => {
                  onSection(s.id)
                  setMoreOpen(false)
                }}
                aria-current={active ? 'page' : undefined}
                title={s.hint}
                className="fcf-tab"
              >
                <TabIcon id={s.id} />
                <span>{s.label}</span>
              </button>
            )
          })}
        </div>
        {extraTabs.length > 0 ? (
          <button
            type="button"
            onClick={() => setMoreOpen((v) => !v)}
            aria-expanded={moreOpen}
            aria-label="Mais secções"
            title="Integrações, Onboarding Comercial e Relatório Executivo"
            className="fcf-tab"
            style={
              extraTabs.some((t) => t.id === section)
                ? { background: 'var(--fcf-ac)', color: '#1b0a2e', fontWeight: 700 }
                : undefined
            }
          >
            <span>+</span>
          </button>
        ) : null}
      </div>
    </>
  )
}
