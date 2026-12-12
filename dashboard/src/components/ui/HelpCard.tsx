/** Cartão de ajuda "?" — atalhos de teclado e como falar com o assistente. */
import { useState } from 'react'
import { FloatingCard } from './FloatingCard'

export function HelpCard() {
  const [open, setOpen] = useState(false)
  return (
    <div className="fixed bottom-24 right-4 z-40 flex flex-col items-end gap-2">
      {open ? (
        <div className="w-[min(92vw,340px)]">
          <FloatingCard tilt={0} parallax={false}>
            <h2 className="text-sm font-bold text-slate-100">Atalhos e ajuda</h2>
            <ul className="mt-2 space-y-1 text-xs leading-relaxed text-slate-300">
              <li><kbd className="rounded bg-white/15 px-1 font-mono">1</kbd>–<kbd className="rounded bg-white/15 px-1 font-mono">7</kbd> muda de aba</li>
              <li><kbd className="rounded bg-white/15 px-1 font-mono">R</kbd> recarrega o ecrã atual</li>
              <li><kbd className="rounded bg-white/15 px-1 font-mono">M</kbd> alterna REAL / SIMULAÇÃO</li>
              <li><kbd className="rounded bg-white/15 px-1 font-mono">V</kbd> segura para falar (push-to-talk)</li>
              <li className="pt-1 text-slate-400">Clica no olho para ele piscar. O chão reage ao rato; clica no chão para um pulso.</li>
            </ul>
            <button
              type="button"
              onClick={() => setOpen(false)}
              className="dream-focus mt-3 rounded-lg border border-white/25 bg-white/10 px-3 py-1 text-xs font-semibold text-slate-100"
            >
              Fechar ajuda
            </button>
          </FloatingCard>
        </div>
      ) : null}
      <button
        type="button"
        aria-label="Ajuda e atalhos"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className="dream-focus flex h-11 w-11 items-center justify-center rounded-full border border-white/30 bg-black/50 text-lg font-bold text-slate-100 backdrop-blur hover:border-[var(--accent-border)]"
      >
        ?
      </button>
    </div>
  )
}
