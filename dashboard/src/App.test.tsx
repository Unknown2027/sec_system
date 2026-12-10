import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import App from './App'

beforeEach(() => {
  localStorage.clear()
  vi.stubGlobal('fetch', vi.fn(async () => ({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ status: 'ok' }),
  })))
})

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('App (smoke)', () => {
  it('sem sessão mostra o Login e rejeita JWT inválido', async () => {
    const user = userEvent.setup()
    render(<App />)
    expect(screen.getByRole('heading', { name: /Centro de Comando SOC/ })).toBeInTheDocument()

    await user.type(screen.getByLabelText(/Token JWT/), 'token-invalido')
    await user.click(screen.getByRole('button', { name: /Entrar \(modo REAL\)/ }))
    expect(await screen.findByText(/Não foi possível iniciar sessão/)).toBeInTheDocument()
  })

  it('modo SIMULAÇÃO entra sem API e navega por Visão Geral + 5 ecrãs marcados como simulação', async () => {
    const user = userEvent.setup()
    render(<App />)

    await user.click(screen.getByRole('button', { name: /Entrar em modo SIMULAÇÃO/ }))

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
