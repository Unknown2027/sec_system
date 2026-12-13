import { useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { useSession } from '../session/sessionContext'
import { Banner, Field, GhostButton, PrimaryButton, TextArea } from './ui'
import { SkyLayers } from './scene/SkyLayers'
import { WaveFloor } from './scene/WaveFloor'
import { LivingEye } from './scene/LivingEye'
import { usePointer } from '../hooks/usePointer'

const SSO_URL: string = (import.meta.env.VITE_SSO_URL as string | undefined) ?? ''

export function Login() {
  const { loginComToken, loginSimulation } = useSession()
  const [token, setToken] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const eyeRef = useRef<HTMLDivElement | null>(null)
  const pointerRef = usePointer(eyeRef)

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      await loginComToken(token)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JWT inválido')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="relative min-h-screen">
      <SkyLayers mode="simulation" />
      <WaveFloor mood="normal" mode="simulation" pointerRef={pointerRef} className="fcf-canvas" />

      <div className="fcf-shell flex flex-col items-center justify-center pt-6">
        <div className="fcf-hero mb-4">
          <LivingEye mood="normal" mode="simulation" pointerRef={pointerRef} eyeRef={eyeRef} />
        </div>

        <div className="fcf-panel">
          <div className="text-center">
            <div className="fcf-logo mx-auto mb-3 text-lg" aria-hidden="true">F</div>
            <h1 className="text-2xl font-bold text-[var(--fcf-ink)]">FCF · Centro de Comando SOC</h1>
            <p className="fcf-sub mx-auto max-w-lg">
              Dashboard operacional sobre o Control Plane <code>/api</code>.
              A identidade e o tenant (<code>client_id</code>) vêm do JWT.
            </p>
          </div>

          <form onSubmit={onSubmit} className="mt-5 space-y-3">
            <h2 className="text-base font-bold text-[var(--fcf-ink)]">Autenticação SSO / OIDC</h2>
            {SSO_URL ? (
              <a
                href={SSO_URL}
                className="fcf-btn fcf-btn--primary flex w-full items-center justify-center"
              >
                Entrar com SSO (OIDC)
              </a>
            ) : null}
            <Field
              label="Access token do IdP (fallback dev)"
              htmlFor="jwt"
              hint="Claims esperadas: sub, client_id, role, mfa. Trocado por sessão cookie HttpOnly + CSRF."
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
          </form>

          <div className="fcf-strip mt-5 flex-col items-start gap-2 sm:flex-row sm:items-center">
            <div>
              <p className="text-sm font-bold text-[var(--fcf-ac)]">Sem Control Plane disponível? Modo SIMULAÇÃO (dry_run)</p>
              <p className="text-xs text-[var(--fcf-mut)]">
                Explora todos os ecrãs com incidentes, kill-chain, XAI, ledger e perícia sintéticos.
              </p>
            </div>
            <GhostButton type="button" onClick={loginSimulation} className="shrink-0">
              Entrar em modo SIMULAÇÃO
            </GhostButton>
          </div>
        </div>
      </div>
    </div>
  )
}
