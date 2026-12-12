/**
 * VoicePanel — painel do assistente de voz (canto superior direito, 300px;
 * em fluxo normal abaixo do cabeçalho em ecrãs <1200px via CSS).
 * Mostra estado, idioma, mute, alertas falados e a linha audit_log.
 * É só apresentação: os controlos chamam callbacks do Prompt 13.
 */
import { useVoiceUi, voiceUiStore } from './voiceUiStore'
import { cx } from '../../lib/format'

const STATE_CHIP: Record<string, { label: string; cls: string }> = {
  idle: { label: 'Pronto', cls: 'border-teal-300/60 bg-teal-400/15 text-teal-100' },
  listen: { label: 'Ouvindo', cls: 'border-cyan-300/70 bg-cyan-400/20 text-cyan-100' },
  proc: { label: 'Processando', cls: 'border-violet-300/70 bg-violet-400/20 text-violet-100' },
  speak: { label: 'Falando', cls: 'border-amber-300/70 bg-amber-400/20 text-amber-100' },
  off: { label: 'Desativado', cls: 'border-white/20 bg-white/5 text-slate-400' },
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
  const chip = STATE_CHIP[voice.state] ?? STATE_CHIP.off!
  const disabled = voice.state === 'off'

  return (
    <section
      aria-label="Assistente de Voz"
      className="dream-card w-full p-3 text-sm @container"
      data-testid="voice-panel"
    >
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-sm font-bold text-slate-100">Assistente de Voz</h2>
        <span className={cx('rounded-full border px-2 py-0.5 text-[11px] font-bold', chip.cls)} role="status">
          {voice.muted && voice.state !== 'speak' ? 'Silenciado' : chip.label}
        </span>
      </div>

      <div className="mt-2 flex flex-wrap items-center gap-2">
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
          className="dream-focus rounded-lg border border-white/25 bg-black/40 px-2 py-1 text-xs text-slate-100 disabled:opacity-40"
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
          className="dream-focus rounded-lg border border-white/25 bg-white/10 px-2.5 py-1 text-xs font-semibold text-slate-100 disabled:opacity-40"
        >
          {voice.muted ? 'Mutado' : 'Mutar'}
        </button>
        <button
          type="button"
          disabled={disabled}
          onClick={onToggleAlerts}
          aria-pressed={voice.alertsEnabled}
          className="dream-focus rounded-lg border border-white/25 bg-white/10 px-2.5 py-1 text-xs font-semibold text-slate-100 disabled:opacity-40"
        >
          Alertas falados {voice.alertsEnabled ? 'Ativo' : 'Desativado'}
        </button>
      </div>

      <p className="mt-2 break-all font-mono text-[11px] text-slate-400" aria-live="polite">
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
                className="dream-focus rounded-full border border-dashed border-white/25 px-2 py-1 text-[11px] text-slate-300 hover:border-white/50 disabled:opacity-40"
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
