import { render, screen, fireEvent, act } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { SessionCtx, SIM_IDENTITY } from '../session/sessionContext'
import { Layout } from '../components/Layout'
import { voiceUiStore } from '../features/voice-ui/voiceUiStore'
import { sceneStore } from '../hooks/sceneStore'

function withSession(section: 'overview' | 'posture' | 'counter' = 'overview') {
  return render(
    <SessionCtx.Provider
      value={{
        identity: { ...SIM_IDENTITY, clientId: 'tenant-a', subject: 'soc1' },
        mode: 'simulation',
        booting: false,
        loginComToken: async () => undefined,
        loginSimulation: () => undefined,
        logout: () => undefined,
        setMode: () => undefined,
      }}
    >
      <Layout section={section} onSection={() => undefined} healthOk={null} voiceEnabled={false} ttsAlerts={false}>
        <p>Conteúdo do ecrã {section}</p>
      </Layout>
    </SessionCtx.Provider>,
  )
}

beforeEach(() => {
  voiceUiStore.reset()
  sceneStore.reset()
  // rAF estático: loops de animação (olho/chão/parallax) não disparam em teste.
  vi.stubGlobal('requestAnimationFrame', vi.fn(() => 1))
})

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

describe('Olho Onírico — Layout', () => {
  it('voz desativada: microfone desativado, sem efeitos e sem pedidos', () => {
    withSession()
    const mic = screen.getByRole('button', { name: /Microfone/ })
    expect(mic).toBeDisabled()
    expect(mic).toHaveAttribute('aria-label')
    expect(screen.getAllByText(/Desativado/).length).toBeGreaterThan(0)
    expect(screen.getByText(/A voz nunca executa/)).toBeInTheDocument()
  })

  it('mostra as 7 abas, olho clicável e cartões Ações Rápidas/Debug', () => {
    withSession()
    expect(screen.getByRole('button', { name: /Olho Onírico/ })).toBeInTheDocument()
    for (const label of ['Visão Geral', 'Postura & Onboarding', 'Opt-in & Deception', 'Agentes', 'Consola Tática', 'Contra-Ofensiva & Ledger', 'Perícia & Atribuição']) {
      expect(screen.getByRole('button', { name: label })).toBeInTheDocument()
    }
    expect(screen.getByText('Ações Rápidas')).toBeInTheDocument()
    expect(screen.getByText('Debug')).toBeInTheDocument()
    expect(screen.getByText('Atualizar indicadores')).toBeInTheDocument()
    expect(screen.getAllByText('Recarregar').length).toBeGreaterThan(0)
  })

  it('erro do Control Plane vira toast rosa + linha no Debug', async () => {
    withSession()
    act(() => {
      sceneStore.publish('danger', 'Control Plane: HTTP 502 — verifica JWT, rede e tenant.')
    })
    expect(await screen.findByRole('alert')).toHaveTextContent(/HTTP 502/)
    expect(screen.getAllByText(/HTTP 502/).length).toBeGreaterThan(1)
  })

  it('atalhos 1–6 mudam de aba; ignorados em campos de texto', () => {
    const onSection = vi.fn()
    render(
      <SessionCtx.Provider
        value={{
          identity: { ...SIM_IDENTITY },
          mode: 'simulation',
          booting: false,
          loginComToken: async () => undefined,
          loginSimulation: () => undefined,
          logout: () => undefined,
          setMode: () => undefined,
        }}
      >
        <Layout section="overview" onSection={onSection} healthOk={null}>
          <input aria-label="campo" />
          <p>x</p>
        </Layout>
      </SessionCtx.Provider>,
    )
    fireEvent.keyDown(window, { key: '2' })
    expect(onSection).toHaveBeenCalledWith('posture')
    fireEvent.keyDown(screen.getByLabelText('campo'), { key: '3' })
    expect(onSection).toHaveBeenCalledTimes(1)
  })

  it('draft de voz mostra banner âmbar com [A PREENCHER] no destino', () => {
    withSession('counter')
    act(() => {
      voiceUiStore.setDraft({
        text: 'Bloqueia o IP',
        fields: { action: 'block_ip', target: '[A PREENCHER]' },
        screenHint: 'counter',
        requires_manual_confirmation: true,
      })
    })
    expect(screen.getByText(/Rascunho preenchido por voz — revise e confirme manualmente/)).toBeInTheDocument()
    expect(screen.getByText(/\[A PREENCHER\]/)).toBeInTheDocument()
    expect(screen.getByText(/requires_manual_confirmation: true/)).toBeInTheDocument()
    expect(screen.getByText(/Rever e confirmar \(MFA \/ 4 olhos\)/)).toBeInTheDocument()
    expect(screen.getByText(/Descartar/)).toBeInTheDocument()
  })

  it('mudança de secção dispara efeito túnel de velocidade (dream-tunnel)', () => {
    const spy = vi.fn()
    window.addEventListener('dream-tunnel', spy)
    const { rerender } = render(
      <SessionCtx.Provider
        value={{
          identity: { ...SIM_IDENTITY },
          mode: 'simulation',
          booting: false,
          loginComToken: async () => undefined,
          loginSimulation: () => undefined,
          logout: () => undefined,
          setMode: () => undefined,
        }}
      >
        <Layout section="overview" onSection={() => undefined} healthOk={null}>
          <p>A</p>
        </Layout>
      </SessionCtx.Provider>,
    )
    expect(spy).not.toHaveBeenCalled()
    rerender(
      <SessionCtx.Provider
        value={{
          identity: { ...SIM_IDENTITY },
          mode: 'simulation',
          booting: false,
          loginComToken: async () => undefined,
          loginSimulation: () => undefined,
          logout: () => undefined,
          setMode: () => undefined,
        }}
      >
        <Layout section="tactical" onSection={() => undefined} healthOk={null}>
          <p>B</p>
        </Layout>
      </SessionCtx.Provider>,
    )
    expect(spy).toHaveBeenCalledTimes(1)
    const detail = (spy.mock.calls[0]![0] as CustomEvent).detail as { from: string; to: string }
    expect(detail).toMatchObject({ from: 'overview', to: 'tactical' })
    window.removeEventListener('dream-tunnel', spy)
  })

  it('efeitos de voz input (listen) e output (Ouvir Briefing) ativam fases visuais distintas', () => {
    withSession('posture')
    const btnBriefing = screen.getByRole('button', { name: 'Ouvir Briefing' })
    fireEvent.click(btnBriefing)
    expect(document.body.dataset.voice).toBe('speak')
    expect(screen.getByText(/Briefing Sentinela:/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Microfone/ })).toBeDisabled()

    fireEvent.click(screen.getByRole('button', { name: 'Parar Briefing' }))
    expect(voiceUiStore.getSnapshot().briefingActive).toBe(false)

    act(() => {
      voiceUiStore.setEnabled(true)
      voiceUiStore.setState('listen')
      voiceUiStore.setAmplitude(0.72)
    })
    expect(document.body.dataset.voice).toBe('listen')
    expect(screen.getByText('A ouvir…').closest('.fcf-subtitles')).toHaveAttribute('data-voice-phase', 'listen')
  })
})

