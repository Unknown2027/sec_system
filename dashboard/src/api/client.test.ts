import { describe, expect, it } from 'vitest'
import { decodeJwtPayload, sessionFromToken } from './client'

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
})
