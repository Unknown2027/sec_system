/**
 * Atalhos de teclado da consola:
 *   1–7  → secções (Visão Geral … Perícia & Atribuição)
 *   R    → recarregar (re-executa o refresh do ecrã ativo via onReload)
 *   M    → alternar REAL/SIMULAÇÃO (com confirmação ao ir para REAL)
 *   V    → push-to-talk por voz (segurar = gravar; tratado em VoiceMicButton)
 *
 * Ignora quando o foco está em input/select/textarea/contentEditable
 * (não rouba teclas a formulários) ou com modificadores (Ctrl/Meta/Alt).
 */
import { useEffect } from 'react'
import { SECTIONS } from '../components/sections'
import type { SectionId } from '../components/sections'

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  const tag = target.tagName
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true
  if (target.isContentEditable) return true
  return false
}

export function useKeyboardShortcuts(opts: {
  onSection: (s: SectionId) => void
  onReload: () => void
  onToggleMode: () => void
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return
      if (isEditableTarget(e.target)) return
      const key = e.key
      const num = Number.parseInt(key, 10)
      if (num >= 1 && num <= SECTIONS.length && String(num) === key) {
        const sec = SECTIONS[num - 1]
        if (sec) {
          e.preventDefault()
          opts.onSection(sec.id)
        }
        return
      }
      if (key === 'r' || key === 'R') {
        e.preventDefault()
        opts.onReload()
      } else if (key === 'm' || key === 'M') {
        e.preventDefault()
        opts.onToggleMode()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [opts])
}
