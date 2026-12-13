/**
 * VoicePanel — conteúdo do popover de voz (.fcf-pop--voice).
 */
import { useVoiceUi, voiceUiStore } from './voiceUiStore'

const STATE_LABEL: Record<string, string> = {
  idle: 'Pronto',
  listen: 'Ouvindo',
  proc: 'Processando',
  speak: 'Falando',
  off: 'Desativado',
}

const EXAMPLE_COMMANDS = [
  'Mostra-me os incidentes críticos',
  'Qual é o estado do Control Plane?',
  'Abre a contra-ofensiva',
  'Resume o caso CASE-2026-07',
]

export function VoicePanel({
  onToggleMute,
  onToggleAlerts,
  onExampleCommand,
  onLanguageChange,
  showExamples = import.meta.env.DEV,
}: {
  onToggleMute?: () => void
  onToggleAlerts?: () => void
  onExampleCommand?: (cmd: string) => void
  onLanguageChange?: (lang: 'pt-PT' | 'pt-BR' | 'en-US') => void
  showExamples?: boolean
}) {
  const voice = useVoiceUi()
  const label = STATE_LABEL[voice.state] ?? STATE_LABEL.off!
  const disabled = voice.state === 'off'

  return (
    <section aria-label="Assistente de Voz" data-testid="voice-panel">
      <div className="flex items-center gap-2">
        <h2 className="text-sm font-bold text-slate-100">Assistente de Voz</h2>
        <span className="fcf-chip-state" role="status">
          {voice.muted && voice.state !== 'speak' ? 'Silenciado' : label}
        </span>
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <label className="text-xs text-slate-300" htmlFor="voice-ui-lang">Idioma</label>
        <select
          id="voice-ui-lang"
          value={voice.language}
          disabled={disabled}
          onChange={(e) => {
            const lang = e.target.value as 'pt-PT' | 'pt-BR' | 'en-US'
            voiceUiStore.setLanguage(lang)
            onLanguageChange?.(lang)
          }}
          className="rounded-full border border-white/25 bg-black/40 px-2.5 py-1 text-xs text-slate-100 disabled:opacity-40"
        >
          <option value="pt-PT">pt-PT</option>
          <option value="pt-BR">pt-BR</option>
          <option value="en-US">en-US</option>
        </select>
        <button
          type="button"
          disabled={disabled}
          onClick={onToggleMute}
          aria-pressed={voice.muted}
          className="fcf-pill disabled:opacity-40"
        >
          {voice.muted ? 'Mutado' : 'Mutar'}
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={onToggleAlerts}
          aria-pressed={voice.alertsEnabled}
          className="fcf-pill disabled:opacity-40"
        >
          Alertas falados {voice.alertsEnabled ? 'Ativo' : 'Desativado'}
        </button>
      </div>

      <p className="fcf-mono" aria-live="polite">
        {voice.lastAudit ?? 'audit_log ← voice_command · intent=—'}
      </p>

      <p className="mt-2 text-[11px] leading-relaxed text-slate-400">
        Segura o microfone (ou a tecla V) para falar. A voz nunca executa ações críticas.
      </p>

      {showExamples ? (
        <div className="mt-3">
          <p className="text-[11px] font-bold uppercase tracking-wide text-slate-400">Comandos de exemplo (dev)</p>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            {EXAMPLE_COMMANDS.map((c) => (
              <button
                key={c}
                type="button"
                disabled={disabled}
                onClick={() => onExampleCommand?.(c)}
                className="rounded-full border border-dashed border-white/25 px-2.5 py-1 text-[11px] text-slate-300 hover:border-white/50 disabled:opacity-40"
              >
                {c}
              </button>
            ))}
          </div>
        </div>
      ) : null}
    </section>
  )
}
