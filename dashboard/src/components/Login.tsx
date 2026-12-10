import { useState } from 'react'
import type { FormEvent } from 'react'
import { useSession } from '../session/sessionContext'
import { Banner, Field, GhostButton, PrimaryButton, TextArea } from './ui'

export function Login() {
  const { login, loginSimulation } = useSession()
  const [token, setToken] = useState('')
  const [error, setError] = useState<string | null>(null)

  function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    try {
      login(token)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JWT inválido')
    }
  }

  return (
    <div className="flex min-h-screen items-center justify-center bg-ink px-4 py-10 text-slate-100">
      <div className="w-full max-w-xl space-y-4">
        <div className="text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-accent text-xl font-black text-ink" aria-hidden="true">
            F
          </div>
          <h1 className="text-2xl font-black">FCF · Centro de Comando SOC</h1>
          <p className="mt-1 text-sm text-muted">
            Dashboard operacional sobre o Control Plane <span className="font-mono">/api</span> (Passo 6).
            A identidade e o tenant (<span className="font-mono">client_id</span>) vêm do JWT — nunca são editáveis aqui.
          </p>
        </div>

        <form
          onSubmit={onSubmit}
          className="space-y-3 rounded-2xl border border-edge bg-panel p-5 shadow-xl shadow-black/30"
        >
          <h2 className="text-base font-bold">Autenticação (JWT HS256 do IdP)</h2>
          <Field
            label="Token JWT (Bearer)"
            htmlFor="jwt"
            hint="Claims obrigatórias: sub, client_id, role. Papéis: viewer, soc_analyst, incident_responder, forensic_investigator, legal_approver, admin."
          >
            <TextArea
              id="jwt"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOi…"
              autoComplete="off"
              spellCheck={false}
              required
            />
          </Field>
          {error ? <Banner tone="danger">Não foi possível iniciar sessão: {error}</Banner> : null}
          <PrimaryButton type="submit" className="w-full">
            Entrar (modo REAL)
          </PrimaryButton>
          <p className="text-center text-xs text-muted">
            O token é guardado apenas neste browser (localStorage) e enviado como
            <span className="font-mono"> Authorization: Bearer</span> ao Control Plane.
          </p>
        </form>

        <div className="rounded-2xl border border-warn/50 bg-warn/10 p-4">
          <p className="text-sm font-bold text-warn">Sem Control Plane disponível? Modo SIMULAÇÃO (dry_run)</p>
          <p className="mt-1 text-xs text-slate-300">
            Explora todos os ecrãs com incidentes, kill-chain, XAI, ledger e perícia sintéticos,
            claramente marcados como simulação. Nada é enviado para a API real neste modo.
          </p>
          <GhostButton type="button" onClick={loginSimulation} className="mt-3">
            Entrar em modo SIMULAÇÃO
          </GhostButton>
        </div>
      </div>
    </div>
  )
}
