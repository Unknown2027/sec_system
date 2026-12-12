import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { SessionCtx, SIM_IDENTITY } from '../../session/sessionContext'
import { VoiceDock } from './VoiceDock'

function withSession(ui: React.ReactNode, mode: 'real' | 'simulation' = 'real') {
  return render(
    <SessionCtx.Provider
      value={{
        identity: { ...SIM_IDENTITY, clientId: 'tenant-a', subject: 'soc1' },
        mode,
        booting: false,
        loginComToken: async () => undefined,
        loginSimulation: () => undefined,
        logout: () => undefined,
        setMode: () => undefined,
      }}
    >
      {ui}
    </SessionCtx.Provider>,
  )
}

describe('VoiceDock (Prompt 13)', () => {
  it('mostra estado desativado por defeito (INV-1)', () => {
    withSession(<VoiceDock enabled={false} ttsAlerts={false} />)
    expect(screen.getByText(/Voz desativada \(INV-1\)/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Segurar para falar/ })).toBeNull()
  })

  it('com opt-in mostra push-to-talk, mute e seletor de idioma', () => {
    withSession(<VoiceDock enabled ttsAlerts={false} />)
    expect(screen.getByRole('button', { name: /Segurar para falar/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: /Silenciar/ })).toBeInTheDocument()
    expect(screen.getByLabelText('Idioma')).toBeInTheDocument()
    expect(screen.getByText(/Pronto/)).toBeInTheDocument()
  })

  it('modo mutado: botão muda para ativar som', () => {
    withSession(<VoiceDock enabled ttsAlerts={false} />)
    fireEvent.click(screen.getByRole('button', { name: /Silenciar/ }))
    expect(screen.getByRole('button', { name: /Ativar som/ })).toBeInTheDocument()
    expect(screen.getByText(/Silenciado/)).toBeInTheDocument()
  })

  it('em modo simulação o microfone fica indisponível', () => {
    withSession(<VoiceDock enabled ttsAlerts={false} />, 'simulation')
    const btn = screen.getByRole('button', { name: /Segurar para falar/ })
    fireEvent.click(btn)
    // push-to-talk é no-op em simulação (estado não muda para Ouvindo)
    expect(screen.queryByText(/Ouvindo/)).toBeNull()
    void vi
  })
})
