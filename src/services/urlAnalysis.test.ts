import { afterEach, describe, expect, it, vi } from 'vitest'
import { analyzeUrl, ApiError, validateUrlInput } from './urlAnalysis'
import { analysisPayload } from '../test/fixtures'

afterEach(() => {
  vi.unstubAllGlobals()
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
})
