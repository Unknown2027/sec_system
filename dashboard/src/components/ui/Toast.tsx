/** Toasts animados no canto superior esquerdo (erros a rosa). Lêem a sceneStore. */
import { useScene, sceneStore } from '../../hooks/sceneStore'
import { cx } from '../../lib/format'

export function ToastStack() {
  const scene = useScene()
  if (scene.toasts.length === 0) return null
  return (
    <div className="pointer-events-none fixed left-4 top-4 z-50 flex w-[min(92vw,380px)] flex-col gap-2" aria-live="polite">
      {scene.toasts.map((t) => {
        const styles =
          t.tone === 'danger'
            ? 'border-rose-300/70 bg-rose-950/85 text-rose-50'
            : t.tone === 'warn'
              ? 'border-amber-300/60 bg-amber-950/85 text-amber-50'
              : t.tone === 'ok'
                ? 'border-teal-300/60 bg-teal-950/85 text-teal-50'
                : 'border-white/30 bg-black/75 text-slate-100'
        return (
          <div
            key={t.id}
            role={t.tone === 'danger' ? 'alert' : 'status'}
            className={cx(
              'dream-toast pointer-events-auto flex items-start gap-2 rounded-2xl border px-3 py-2.5 text-sm shadow-2xl backdrop-blur',
              styles,
            )}
          >
            <span className="mt-0.5 inline-block h-2 w-2 shrink-0 rounded-full bg-current" aria-hidden="true" />
            <span className="min-w-0 flex-1 break-words">{t.text}</span>
            <button
              type="button"
              onClick={() => sceneStore.dismissToast(t.id)}
              aria-label="Fechar aviso"
              className="dream-focus shrink-0 rounded-full px-1 text-current opacity-70 hover:opacity-100"
            >
              ×
            </button>
          </div>
        )
      })}
    </div>
  )
}
