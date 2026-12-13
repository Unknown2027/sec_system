/** Toasts animados no canto superior esquerdo (.fcf-toasts / .fcf-toast). */
import { useScene, sceneStore } from '../../hooks/sceneStore'

export function ToastStack() {
  const scene = useScene()
  if (scene.toasts.length === 0) return null
  return (
    <div className="fcf-toasts" aria-live="polite">
      {scene.toasts.map((t) => (
        <div
          key={t.id}
          role={t.tone === 'danger' ? 'alert' : 'status'}
          className={`fcf-toast flex items-start gap-2.5 ${t.tone === 'danger' ? 'fcf-toast--error' : ''}`}
        >
          <span className="fcf-dot mt-1.5" aria-hidden="true" />
          <span className="min-w-0 flex-1 break-words">{t.text}</span>
          <button
            type="button"
            onClick={() => sceneStore.dismissToast(t.id)}
            aria-label="Fechar aviso"
            className="shrink-0 rounded-full px-1 text-current opacity-70 hover:opacity-100"
          >
            ×
          </button>
        </div>
      ))}
    </div>
  )
}
