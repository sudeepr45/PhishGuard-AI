import { API_BASE } from '../runtimeConfig'
import { ApiError } from './urlAnalysis'

export type ThreatIntelResult = {
  status: 'known_threat' | 'no_match' | 'unavailable' | 'rate_limited'
  source: string
  reason?: string
  threat_types?: string[]
  interpretation?: string
}

export async function checkThreatIntel(url: string): Promise<ThreatIntelResult> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}/threat-intel`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ url }),
    })
  } catch {
    throw new ApiError('Could not reach the threat-intelligence service.')
  }
  let body: unknown
  try { body = await response.json() } catch { throw new ApiError('The threat-intelligence service returned invalid JSON.', response.status) }
  if (!response.ok) {
    const detail = typeof body === 'object' && body !== null && 'detail' in body && typeof body.detail === 'string'
      ? body.detail : `Threat-intelligence lookup returned HTTP ${response.status}.`
    throw new ApiError(detail, response.status)
  }
  if (typeof body !== 'object' || body === null || !('status' in body) || !('source' in body) ||
    !['known_threat', 'no_match', 'unavailable', 'rate_limited'].includes(String(body.status)) || typeof body.source !== 'string' ||
    ('threat_types' in body && (!Array.isArray(body.threat_types) || !body.threat_types.every((item) => typeof item === 'string')))) {
    throw new ApiError('The threat-intelligence service returned an unexpected result.')
  }
  return body as ThreatIntelResult
}
