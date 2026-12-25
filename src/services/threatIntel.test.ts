import { afterEach, describe, expect, it, vi } from 'vitest'
import { checkThreatIntel } from './threatIntel'

afterEach(() => vi.unstubAllGlobals())

describe('threat intelligence client', () => {
  it('sends an explicit lookup separately from URL classification', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({ status: 'known_threat', source: 'Google Safe Browsing', threat_types: ['SOCIAL_ENGINEERING'] }) } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const result = await checkThreatIntel('https://example.com/')
    expect(fetchMock.mock.calls[0][0]).toContain('/threat-intel')
    expect(JSON.parse(fetchMock.mock.calls[0][1].body as string)).toEqual({ url: 'https://example.com/' })
    expect(result.status).toBe('known_threat')
  })

  it('keeps unavailable distinct from an empty match result', async () => {
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ status: 'no_match', source: 'Google Safe Browsing' }) })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ status: 'unavailable', source: 'Google Safe Browsing', reason: 'provider_timeout' }) }))
    expect((await checkThreatIntel('https://example.com/')).status).toBe('no_match')
    expect((await checkThreatIntel('https://example.com/')).status).toBe('unavailable')
  })
})
