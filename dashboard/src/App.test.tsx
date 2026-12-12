import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'

beforeEach(() => {
  localStorage.clear()
  // Mock por caminho: /healthz ok; /auth/session GET falha (sem cookie);
  // POST /auth/session troca o JWT por sessão (201) — nunca guarda o token.
  vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
    const u = String(url)
    if (u.includes('/api/v1/auth/session')) {
      if (init?.method === 'POST') {
        return {
          ok: true,
          status: 201,
          text: async () => JSON.stringify({
            subject: 'soc@org', client_id: 'tenant-a', role: 'soc_analyst', mfa: true, csrf_token: 'csrf-test',
          }),
        }
      }
      return { ok: false, status: 401, text: async () => JSON.stringify({ error: 'não autenticado' }) }
    }
    return {
      ok: true,
      status: 200,
      text: async () => JSON.stringify({ status: 'ok' }),
    }
  }))
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('App (smoke)', () => {
  it('sem sessão mostra o Login (SSO/OIDC) e NÃO guarda JWT em localStorage', async () => {
    const user = userEvent.setup()
    render(<App />)
    expect(await screen.findByRole('heading', { name: /Centro de Comando SOC/ })).toBeInTheDocument()
    expect(screen.getByText(/Autenticação SSO \/ OIDC/)).toBeInTheDocument()

    const fakeJwt = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzb2NAb3JnIn0.assinatura'
    await user.type(screen.getByLabelText(/Access token do IdP/), fakeJwt)
    await user.click(screen.getByRole('button', { name: /Entrar \(modo REAL\)/ }))

    // Entrou via cookie (mock 201) e o JWT nunca foi persistido.
    expect(await screen.findByRole('heading', { name: /Visão Geral do SOC/ })).toBeInTheDocument()
    expect(localStorage.getItem('fcf-dashboard-jwt')).toBeNull()
  })

  it('modo SIMULAÇÃO entra sem API e navega por Visão Geral + 5 ecrãs marcados como simulação', async () => {
    const user = userEvent.setup()
    render(<App />)

    await user.click(await screen.findByRole('button', { name: /Entrar em modo SIMULAÇÃO/ }))

    // Ecrã inicial: Visão Geral (novo default)
    expect(await screen.findByRole('heading', { name: /Visão Geral do SOC/ })).toBeInTheDocument()
    expect(screen.getAllByText(/SIMULAÇÃO · dry_run/).length).toBeGreaterThan(0)

    // Ecrã 2: Postura
    await user.click(screen.getByRole('button', { name: 'Postura & Onboarding' }))
    expect(await screen.findByRole('heading', { name: /Onboarding e Postura/ })).toBeInTheDocument()
    expect(await screen.findByText('dc01')).toBeInTheDocument()

    // Ecrã 3: Opt-in & Deception
    await user.click(screen.getByRole('button', { name: 'Opt-in & Deception' }))
    expect(await screen.findByRole('heading', { name: /Módulos Opt-in e Cyber Deception/ })).toBeInTheDocument()

    // Ecrã 4: Consola Tática com incidente sintético + XAI
    await user.click(screen.getByRole('button', { name: 'Consola Tática' }))
    expect(await screen.findByRole('heading', { name: /Consola Tática de Incidentes/ })).toBeInTheDocument()
    expect(await screen.findByRole('tab', { name: /inc-sim-0001/ })).toBeInTheDocument()

    // Ecrã 5: Contra-Ofensiva & Ledger com entrada sintética no ledger
    await user.click(screen.getByRole('button', { name: 'Contra-Ofensiva & Ledger' }))
    expect(await screen.findByRole('heading', { name: /Contra-Ofensiva e Ledger/ })).toBeInTheDocument()
    expect(await screen.findByText('act-sim-100')).toBeInTheDocument()

    // Ecrã 6: Perícia & Atribuição
    await user.click(screen.getByRole('button', { name: 'Perícia & Atribuição' }))
    expect(await screen.findByRole('heading', { name: /Perícia/ })).toBeInTheDocument()
    expect(await screen.findByText(/Cadeia ÍNTEGRA/)).toBeInTheDocument()
  })
})
