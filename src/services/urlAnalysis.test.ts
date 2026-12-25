import { afterEach, describe, expect, it, vi } from 'vitest'
import { analyzeUrl, ApiError, validateUrlInput } from './urlAnalysis'
import { analysisPayload } from '../test/fixtures'

afterEach(() => {
  vi.useRealTimers()
  window.localStorage.clear()
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

describe('validateUrlInput', () => {
  it('accepts HTTP(S) URLs and scheme-less hosts', () => {
    expect(validateUrlInput('https://example.com/login')).toBeNull()
    expect(validateUrlInput('example.com/login')).toBeNull()
  })

  it('rejects empty, unsupported, whitespace and oversized input', () => {
    expect(validateUrlInput('  ')).toMatch(/Enter a URL/)
    expect(validateUrlInput('ftp://example.com')).toMatch(/HTTP or HTTPS/)
    expect(validateUrlInput('https://example.com/a b')).toMatch(/spaces and control characters/)
    expect(validateUrlInput(`https://example.com/${'a'.repeat(8200)}`)).toMatch(/8,192 characters/)
  })
})

describe('analyzeUrl API contract', () => {
  it('sends the URL and parses a valid response', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => analysisPayload,
    } as Response)
    vi.stubGlobal('fetch', fetchMock)

    const result = await analyzeUrl('https://example.com/')

    expect(fetchMock).toHaveBeenCalledOnce()
    expect(fetchMock.mock.calls[0][0]).toBe('/api/analyze')
    expect(JSON.parse(fetchMock.mock.calls[0][1]?.body as string)).toEqual({ url: 'https://example.com/' })
    expect(result.model_version).toBe('url-classifier-3')
    expect(Object.keys(result.measured_features)).toHaveLength(17)
  })

  it('rejects a response with an invalid feature schema', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ ...analysisPayload, measured_features: {} }),
    } as Response)
    vi.stubGlobal('fetch', fetchMock)

    await expect(analyzeUrl('https://example.com/')).rejects.toThrow(ApiError)
  })

  it('surfaces service errors without treating them as successful results', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: false,
      status: 503,
      json: async () => ({ detail: 'The model is unavailable.' }),
    } as Response)
    vi.stubGlobal('fetch', fetchMock)

    await expect(analyzeUrl('https://example.com/')).rejects.toMatchObject({
      name: 'ApiError',
      status: 503,
      message: 'The model is unavailable.',
    })
  })

  it('allows time for a sleeping Render service to wake during URL analysis', async () => {
    vi.useFakeTimers()
    const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener('abort', () => reject(new DOMException('Aborted', 'AbortError')), { once: true })
    }))
    vi.stubGlobal('fetch', fetchMock)

    let settled = false
    const request = analyzeUrl('https://example.com/').then(
      () => { settled = true; return null },
      (error: unknown) => { settled = true; return error },
    )
    await vi.advanceTimersByTimeAsync(60_000)
    expect(settled).toBe(false)

    await vi.advanceTimersByTimeAsync(15_000)
    expect(await request).toMatchObject({
      name: 'ApiError',
      message: 'The analysis service timed out. Try again later.',
    })
  })
})

describe('public-demo browser-local history', () => {
  async function loadPublicDemoApi() {
    vi.stubEnv('VITE_PUBLIC_DEMO', 'true')
    vi.resetModules()
    return import('./urlAnalysis')
  }

  it('saves only a redacted URL result locally and serves history without backend history requests', async () => {
    const submittedUrl = 'https://alice:secret@example.com/private-token?session=hidden#fragment'
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => ({ ...analysisPayload, normalized_url: submittedUrl }),
    } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const api = await loadPublicDemoApi()

    await api.analyzeUrl(submittedUrl)
    const stored = window.localStorage.getItem('phishguard.browser-history.v1')
    expect(stored).toBeTruthy()
    expect(stored).toContain('https://example.com')
    for (const privatePart of ['alice', 'secret', 'private-token', 'session=hidden', '#fragment']) {
      expect(stored).not.toContain(privatePart)
    }

    const page = await api.getAnalysisHistory(10, 0)
    expect(page.total).toBe(1)
    expect(page.items[0].normalized_url).toBe('https://example.com')
    expect(await api.getAnalysisById(page.items[0].id)).toEqual(page.items[0])
    expect(fetchMock.mock.calls.map(([input]) => String(input))).toEqual(['/api/analyze'])
  })

  it('supports deleting individual records and clearing browser-local history', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => analysisPayload,
    } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const api = await loadPublicDemoApi()
    await api.analyzeUrl('https://first.example/')
    await api.analyzeUrl('https://second.example/')

    const page = await api.getAnalysisHistory(10, 0)
    expect(page.total).toBe(2)
    expect((await api.deleteAnalysis(page.items[0].id)).deleted).toBe(true)
    expect((await api.getAnalysisHistory()).total).toBe(1)
    expect((await api.clearAnalysisHistory()).deleted_count).toBe(1)
    expect((await api.getAnalysisHistory()).total).toBe(0)
    expect(fetchMock.mock.calls.map(([input]) => String(input))).toEqual(['/api/analyze', '/api/analyze'])
  })

  it('does not persist email contents or email-analysis results', async () => {
    const emailPayload = {
      headers: { From: 'sender@example.test', 'Reply-To': null, 'Return-Path': null, Subject: 'private subject', Date: null },
      authentication_results: [], authentication_results_warning: 'Unverified header text.',
      received_header_count: 0, extracted_link_count: 0, phishing_link_count: 0, legitimate_link_count: 0,
      unsupported_links: [], links: [], truncated: false, mime_parts_examined: 1,
      triage_summary: 'No supported links found.', limitations: 'No link safety conclusion.',
      email_classification: { status: 'unavailable', prediction: null, phishing_score: null, legitimate_score: null,
        decision_threshold: null, model_version: null, model_algorithm: null, interpretation: 'No result.' },
    }
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => emailPayload } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const api = await loadPublicDemoApi()
    await api.analyzeEmail('Subject: private subject\n\nDo not store this message.')

    expect(window.localStorage.getItem('phishguard.browser-history.v1')).toBeNull()
    expect(fetchMock.mock.calls[0][0]).toBe('/api/analyze-email')
  })
})
