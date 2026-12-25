import { afterEach, describe, expect, it, vi } from 'vitest'
import { inspectEmailAuthentication } from './emailAuthentication'

afterEach(() => vi.unstubAllGlobals())

describe('email DNS authentication client', () => {
  it('sends only domain and DKIM selector to the backend', async () => {
    const payload = {
      domain: 'example.com', spf: { status: 'present', records: [], explanation: 'Published.' },
      dkim: [], dkim_status: 'checked_selectors', dmarc: { status: 'missing', records: [], explanation: 'Missing.' },
      message_authentication: { status: 'not_verified', explanation: 'DNS only.' }, limitations: [],
    }
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => payload } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const result = await inspectEmailAuthentication('example.com', ['google'])
    expect(fetchMock.mock.calls[0][0]).toContain('/email-authentication')
    expect(JSON.parse(fetchMock.mock.calls[0][1].body as string)).toEqual({ domain: 'example.com', selectors: ['google'] })
    expect(result.message_authentication.status).toBe('not_verified')
  })

  it('does not turn unavailable into missing', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({
      domain: 'example.com', spf: { status: 'unavailable', records: [], explanation: 'Unknown.' }, dkim: [],
      dkim_status: 'selector_required', dmarc: { status: 'unavailable', records: [], explanation: 'Unknown.' },
      message_authentication: { status: 'not_verified', explanation: 'No auth.' }, limitations: [],
    }) } as Response))
    expect((await inspectEmailAuthentication('example.com', [])).spf.status).toBe('unavailable')
  })
})
