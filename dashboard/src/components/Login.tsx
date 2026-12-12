import { useState } from 'react'
import type { FormEvent } from 'react'
import { useSession } from '../session/sessionContext'
import { Banner, Field, GhostButton, PrimaryButton, TextArea } from './ui'

// URL do IdP (SSO/OIDC) configurável por ambiente; vazio => sem botão SSO.
const SSO_URL: string = (import.meta.env.VITE_SSO_URL as string | undefined) ?? ''

export function Login() {
  const { loginComToken, loginSimulation } = useSession()
  const [token, setToken] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      // Troca o access token do IdP por sessão cookie HttpOnly+CSRF no
      // servidor. O JWT nunca é guardado no browser (sem localStorage).
      await loginComToken(token)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JWT inválido')
    } finally {
      setBusy(false)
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
          <h2 className="text-base font-bold">Autenticação SSO / OIDC</h2>
          {SSO_URL ? (
            <a
              href={SSO_URL}
              className="flex w-full items-center justify-center rounded-lg bg-accent px-4 py-2 text-sm font-bold text-ink hover:opacity-90"
            >
              Entrar com SSO (OIDC)
            </a>
          ) : null}
          <Field
            label="Access token do IdP (fallback dev)"
            htmlFor="jwt"
            hint="Em produção o token vem do IdP (RS256/EdDSA via JWKS) e é trocado por sessão cookie. Claims: sub, client_id, role, mfa. HS256 só em dev/testes."
          >
            <TextArea
              id="jwt"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOi…"
              autoComplete="off"
              spellCheck={false}
              required
            />
          </Field>
          {error ? <Banner tone="danger">Não foi possível iniciar sessão: {error}</Banner> : null}
          <PrimaryButton type="submit" className="w-full" disabled={busy}>
            {busy ? 'A autenticar…' : 'Entrar (modo REAL)'}
          </PrimaryButton>
          <p className="text-center text-xs text-muted">
            O access token é enviado uma única vez a{' '}
            <span className="font-mono">POST /api/v1/auth/session</span> e trocado por cookie{' '}
            <span className="font-mono">HttpOnly; Secure; SameSite=Strict</span> + CSRF. Nada é guardado em{' '}
            <span className="font-mono">localStorage</span>.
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
