/** Utilitários de apresentação partilhados (sem JSX — ficam fora dos componentes). */

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ')
}

export function fmtMs(ms: number): string {
  if (!ms) return '—'
  return new Date(ms).toLocaleString('pt-PT', {
    day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
  })
}

export function fmtAgo(ms: number, nowMs: number = Date.now()): string {
  const diff = nowMs - ms
  if (diff < 0) return 'no futuro'
  const s = Math.floor(diff / 1000)
  if (s < 60) return `há ${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `há ${m}min`
  const h = Math.floor(m / 60)
  if (h < 48) return `há ${h}h`
  return `há ${Math.floor(h / 24)}d`
}
