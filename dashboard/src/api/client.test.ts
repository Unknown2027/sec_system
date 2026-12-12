import { describe, expect, it, vi } from 'vitest'
import { api, decodeJwtPayload, identityFromSession, sessionFromToken } from './client'

function b64url(value: unknown): string {
  return btoa(JSON.stringify(value))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fakeJwt(payload: Record<string, unknown>): string {
  return `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url(payload)}.assinatura`
}

describe('decodeJwtPayload / sessionFromToken', () => {
  it('extrai sub, client_id, role e mfa de um JWT válido', () => {
    const token = fakeJwt({
      sub: 'analista@org',
      client_id: 'tenant-a',
      role: 'soc_analyst',
      mfa: true,
      exp: Math.floor(Date.now() / 1000) + 3600,
    })
    expect(decodeJwtPayload(token)).toMatchObject({ sub: 'analista@org' })
    const id = sessionFromToken(token)
    expect(id.subject).toBe('analista@org')
    expect(id.clientId).toBe('tenant-a')
    expect(id.role).toBe('soc_analyst')
    expect(id.mfa).toBe(true)
    expect(id.token).toBe(token)
  })

  it('rejeita JWT malformado, sem sub/client_id/role e expirado', () => {
    expect(() => sessionFromToken('nao-e-jwt')).toThrow(/malformado/)
    expect(() => sessionFromToken(fakeJwt({ client_id: 't', role: 'admin' }))).toThrow(/sub/)
    expect(() => sessionFromToken(fakeJwt({ sub: 'u', role: 'admin' }))).toThrow(/client_id/)
    expect(() => sessionFromToken(fakeJwt({ sub: 'u', client_id: 't' }))).toThrow(/role/)
    expect(() => sessionFromToken(fakeJwt({
      sub: 'u', client_id: 't', role: 'admin',
      exp: Math.floor(Date.now() / 1000) - 10,
    }))).toThrow(/expirado/)
  })

describe('sessão por cookie (sem JWT em localStorage)', () => {
  it('identityFromSession não guarda o JWT (token vazio) e traz csrf', () => {
    const id = identityFromSession({
      subject: 'marta@org', client_id: 'tenant-a', role: 'legal_approver', mfa: true, csrf_token: 'csrf-123',
    })
    expect(id.token).toBe('')
    expect(id.subject).toBe('marta@org')
    expect(id.csrfToken).toBe('csrf-123')
    expect(localStorage.getItem('fcf-dashboard-jwt')).toBeNull()
  })

  it('createSession envia credentials:include e NÃO persiste o JWT', async () => {
    const fetchMock = vi.fn(async () => ({
      ok: true,
      status: 201,
      text: async () => JSON.stringify({
        subject: 'marta@org', client_id: 'tenant-a', role: 'legal_approver', mfa: true, csrf_token: 'csrf-999',
      }),
    }))
    vi.stubGlobal('fetch', fetchMock)
    try {
      const info = await api.createSession('access-token-do-idp')
      expect(info.subject).toBe('marta@org')
      const [, init] = (fetchMock as unknown as { mock: { calls: unknown[][] } }).mock.calls[0]!
      expect((init as RequestInit).credentials).toBe('include')
      expect(localStorage.getItem('fcf-dashboard-jwt')).toBeNull()
    } finally {
      vi.unstubAllGlobals()
    }
  })

  it('mutações com sessão cookie enviam X-CSRF-Token', async () => {
    const seen: Record<string, string>[] = []
    const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
      seen.push((init?.headers ?? {}) as Record<string, string>)
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ id: 'appr-1', status: 'pending' }),
      }
    })
    vi.stubGlobal('fetch', fetchMock)
    try {
      const s = identityFromSession({
        subject: 'soc@org', client_id: 'tenant-a', role: 'soc_analyst', mfa: true, csrf_token: 'csrf-abc',
      })
      await api.createApproval(s, { action_type: 'fingerprint_attacker_infra', target: '203.0.113.9' })
      expect(seen[0]?.['X-CSRF-Token']).toBe('csrf-abc')
      expect(seen[0]?.Authorization).toBeUndefined()
    } finally {
      vi.unstubAllGlobals()
    }
  })
})

})
