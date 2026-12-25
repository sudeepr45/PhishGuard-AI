import { afterEach, describe, expect, it, vi } from 'vitest'
import { getWebsiteInspectionCapability } from './serviceCapabilities'

afterEach(() => vi.unstubAllGlobals())

describe('website inspection capability discovery', () => {
  it('reports available only when the API health response explicitly says true', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ website_inspection_available: true }),
    } as Response))

    await expect(getWebsiteInspectionCapability()).resolves.toBe('available')
  })

  it('reports disabled when the backend has omitted the inspection route', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ website_inspection_available: false }),
    } as Response))

    await expect(getWebsiteInspectionCapability()).resolves.toBe('disabled')
  })

  it('fails closed when health data is missing, malformed, or unreachable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: false,
      json: async () => ({ status: 'model_unavailable' }),
    } as Response))
    await expect(getWebsiteInspectionCapability()).resolves.toBe('unknown')

    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')))
    await expect(getWebsiteInspectionCapability()).resolves.toBe('unknown')
  })
})
