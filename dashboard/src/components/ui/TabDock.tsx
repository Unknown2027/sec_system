/**
 * TabDock — barra de abas em pílula fixa em baixo, com indicador deslizante
 * animado e o botão de microfone no início. A barra rola horizontalmente
 * em ecrãs estreitos. Botões reais, foco visível, aria-current.
 */
import { useLayoutEffect, useRef, useState } from 'react'
import { SECTIONS } from '../sections'
import type { SectionId } from '../sections'
import { cx } from '../../lib/format'
import { VoiceMicButton } from '../../features/voice-ui/VoiceMicButton'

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
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([])
  const [ind, setInd] = useState({ x: 0, w: 0 })

  useLayoutEffect(() => {
    const idx = SECTIONS.findIndex((s) => s.id === section)
    const el = itemRefs.current[idx]
    if (el) setInd({ x: el.offsetLeft, w: el.offsetWidth })
  }, [section])

  return (
    <div className="fixed inset-x-0 bottom-3 z-40 flex justify-center px-3">
      <div className="dream-card flex max-w-full items-center gap-2 px-2 py-2">
        <VoiceMicButton onStart={onMicStart ?? (() => undefined)} onStop={onMicStop ?? (() => undefined)} />
        <nav
          aria-label="Secções do SOC"
          className="relative flex max-w-[72vw] items-center gap-1 overflow-x-auto rounded-full p-1 sm:max-w-none"
        >
          {/* Indicador deslizante */}
          <span
            aria-hidden="true"
            className="absolute top-1 bottom-1 rounded-full bg-[var(--accent)] transition-all duration-300 ease-out"
            style={{ left: ind.x, width: ind.w, opacity: ind.w ? 1 : 0 }}
          />
          {SECTIONS.map((s, i) => {
            const active = section === s.id
            return (
              <button
                key={s.id}
                ref={(el) => {
                  itemRefs.current[i] = el
                }}
                type="button"
                onClick={() => onSection(s.id)}
                aria-current={active ? 'page' : undefined}
                title={s.hint}
                className={cx(
                  'dream-focus relative z-10 whitespace-nowrap rounded-full px-3 py-1.5 text-sm font-semibold transition',
                  active ? 'text-[#12062b]' : 'text-slate-100 hover:bg-white/10',
                )}
              >
                {s.label}
              </button>
            )
          })}
        </nav>
      </div>
    </div>
  )
}
