/**
 * DraftBanner — banner âmbar do rascunho preenchido por voz (secção 6.5).
 * Texto exato obrigatório; campos em falta como [A PREENCHER].
 * Botões: "Rever e confirmar (MFA / 4 olhos)" abre o fluxo NORMAL de
 * confirmação da UI (scroll/foco aos campos); "Descartar" limpa.
 * Nenhum botão de voz confirma ações.
 */
import { voiceUiStore, type VoiceDraft } from './voiceUiStore'

export function DraftBanner({ draft, onReview }: { draft: VoiceDraft; onReview?: () => void }) {
  const entries = Object.entries(draft.fields)
  return (
    <div
      role="alert"
      className="rounded-2xl border border-amber-300/70 bg-amber-950/70 px-4 py-3 text-amber-50 backdrop-blur"
    >
      <p className="text-sm font-bold">Rascunho preenchido por voz — revise e confirme manualmente</p>
      {draft.text ? <p className="mt-1 text-sm text-amber-100/90">“{draft.text}”</p> : null}
      {entries.length ? (
        <dl className="mt-2 grid gap-1 text-sm sm:grid-cols-2">
          {entries.map(([k, v]) => (
            <div key={k} className="flex items-baseline gap-2">
              <dt className="shrink-0 font-mono text-[11px] uppercase text-amber-200/80">{k}</dt>
              <dd className={v === '[A PREENCHER]' ? 'font-bold text-amber-300' : 'text-amber-50'}>{v}</dd>
            </div>
          ))}
        </dl>
      ) : null}
      <p className="mt-2 font-mono text-[11px] text-amber-200/70">requires_manual_confirmation: true</p>
      <div className="mt-3 flex flex-wrap gap-2">
        <button
          type="button"
          onClick={onReview}
          className="dream-focus rounded-lg bg-amber-300 px-3 py-1.5 text-sm font-bold text-[#12062b]"
        >
          Rever e confirmar (MFA / 4 olhos)
        </button>
        <button
          type="button"
          onClick={() => voiceUiStore.clearDraft()}
          className="dream-focus rounded-lg border border-amber-200/50 px-3 py-1.5 text-sm font-semibold text-amber-100 hover:bg-amber-400/10"
        >
          Descartar
        </button>
      </div>
    </div>
  )
}
