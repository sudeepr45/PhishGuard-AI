import { afterEach, describe, expect, it, vi } from 'vitest'
import { inspectWebsite, validateInspectionUrl } from './websiteInspection'

afterEach(() => vi.unstubAllGlobals())

describe('website inspection client', () => {
  it('requires explicit HTTP(S) and rejects credentials or nonstandard ports', () => {
    expect(validateInspectionUrl('')).toMatch(/Enter a website URL/)
    expect(validateInspectionUrl('file:///etc/passwd')).toMatch(/HTTP or HTTPS/)
    expect(validateInspectionUrl('https://user@example.com/')).toMatch(/username or password/)
    expect(validateInspectionUrl('https://example.com:8443/')).toMatch(/standard/)
    expect(validateInspectionUrl('https://example.com/')).toBeNull()
  })

  it('sends an inspection request and parses a completed static inspection', async () => {
    const payload = {
      status: 'inspected', requested_url: 'https://example.com/', final_url: 'https://example.com/',
      https_requested: true, https_final: true, redirect_count: 0, redirects: [], http_status: 200,
      title: 'Example', credential_collection_indicated: false,
      signals: { form_count: 0, password_field_count: 0, credential_field_count: 0, external_form_count: 0,
        external_link_count: 0, suspicious_external_link_count: 0, misleading_anchor_count: 0,
        credential_indicators: [], examples: [] },
      limitations: ['JavaScript was not executed.'],
    }
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => payload } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const result = await inspectWebsite('https://example.com/')
    expect(result.status).toBe('inspected')
    expect(fetchMock.mock.calls[0][0]).toBe('/api/inspect-website')
    expect(JSON.parse(fetchMock.mock.calls[0][1].body as string)).toEqual({ url: 'https://example.com/' })
  })

  it('preserves blocked and unavailable as distinct responses', async () => {
    vi.stubGlobal('fetch', vi.fn()
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ status: 'blocked', requested_url: null, reason: 'restricted_host', limitations: ['Not fetched.'] }) })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({ status: 'unavailable', requested_url: 'https://example.com/', reason: 'fetch_failed', limitations: ['No conclusion.'] }) }))
    expect((await inspectWebsite('https://127.0.0.1/')).status).toBe('blocked')
    expect((await inspectWebsite('https://example.com/')).status).toBe('unavailable')
  })
})
