import { API_BASE } from '../runtimeConfig'

export type WebsiteInspectionCapability = 'available' | 'disabled' | 'unknown'

export async function getWebsiteInspectionCapability(): Promise<WebsiteInspectionCapability> {
  const controller = new AbortController()
  const timeout = window.setTimeout(() => controller.abort(), 5_000)
  try {
    const response = await fetch(`${API_BASE}/healthz`, { signal: controller.signal })
    const body: unknown = await response.json()
    if (typeof body !== 'object' || body === null || !('website_inspection_available' in body) ||
      typeof body.website_inspection_available !== 'boolean') return 'unknown'
    return body.website_inspection_available ? 'available' : 'disabled'
  } catch {
    return 'unknown'
  } finally {
    window.clearTimeout(timeout)
  }
}
