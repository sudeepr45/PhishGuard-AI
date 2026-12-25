import { API_BASE } from '../runtimeConfig'
import { ApiError } from './urlAnalysis'

export type WebsiteInspection = {
  status: 'inspected' | 'blocked' | 'unavailable'
  requested_url: string | null
  final_url?: string
  reason?: string
  https_requested?: boolean
  https_final?: boolean
  redirect_count?: number
  redirects?: string[]
  http_status?: number
  title?: string | null
  credential_collection_indicated?: boolean
  signals?: {
    form_count: number
    password_field_count: number
    credential_field_count: number
    external_form_count: number
    external_link_count: number
    suspicious_external_link_count: number
    misleading_anchor_count: number
    credential_indicators: string[]
    examples: string[]
  }
  limitations: string[]
}

export function validateInspectionUrl(value: string): string | null {
  const input = value.trim()
  if (!input) return 'Enter a website URL to inspect.'
  if (input.length > 8192) return 'This URL is longer than the inspection limit of 8,192 characters.'
  if ([...input].some((character) => /\s/u.test(character) || character.codePointAt(0)! < 32 || character.codePointAt(0) === 127 || character === '\\')) {
    return 'Remove spaces and control characters from the URL.'
  }
  try {
    const parsed = new URL(input)
    if (!['http:', 'https:'].includes(parsed.protocol) || !parsed.hostname) return 'Use an HTTP or HTTPS URL.'
    if (parsed.username || parsed.password) return 'Remove username or password information from the URL.'
    if ((parsed.protocol === 'http:' && parsed.port && parsed.port !== '80') || (parsed.protocol === 'https:' && parsed.port && parsed.port !== '443')) {
      return 'Inspection supports only the standard HTTP and HTTPS ports.'
    }
    return null
  } catch {
    return 'Enter a complete HTTP or HTTPS URL.'
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

export async function inspectWebsite(url: string, signal?: AbortSignal): Promise<WebsiteInspection> {
  const controller = new AbortController()
  let timedOut = false
  const abort = () => controller.abort()
  signal?.addEventListener('abort', abort, { once: true })
  const timeout = window.setTimeout(() => { timedOut = true; controller.abort() }, 25_000)
  try {
    let response: Response
    try {
      response = await fetch(`${API_BASE}/inspect-website`, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }), signal: controller.signal,
      })
    } catch {
      if (signal?.aborted) throw new ApiError('Website inspection was cancelled.')
      if (timedOut) throw new ApiError('Website inspection timed out. Try again later.')
      throw new ApiError('Could not reach the inspection service. Check its address and try again.')
    }
    let body: unknown
    try { body = await response.json() } catch { throw new ApiError('The inspection service returned invalid JSON.', response.status) }
    if (!response.ok) {
      const detail = isRecord(body) && typeof body.detail === 'string' ? body.detail : `The inspection service returned HTTP ${response.status}.`
      throw new ApiError(detail, response.status)
    }
    if (!isRecord(body) || !['inspected', 'blocked', 'unavailable'].includes(String(body.status)) ||
      (body.requested_url !== null && typeof body.requested_url !== 'string') ||
      !Array.isArray(body.limitations) || !body.limitations.every((item) => typeof item === 'string')) {
      throw new ApiError('The inspection service returned an unexpected response.')
    }
    if (body.status === 'inspected') {
      if (typeof body.final_url !== 'string' || typeof body.https_requested !== 'boolean' ||
        typeof body.https_final !== 'boolean' || typeof body.redirect_count !== 'number' ||
        typeof body.http_status !== 'number' || (body.title !== null && typeof body.title !== 'string') ||
        !Array.isArray(body.redirects) || !body.redirects.every((item) => typeof item === 'string') ||
        !isRecord(body.signals) || typeof body.credential_collection_indicated !== 'boolean') {
        throw new ApiError('The inspection service returned incomplete inspection findings.')
      }
      const signalRecord = body.signals as Record<string, unknown>
      const signalCounts = ['form_count', 'password_field_count', 'credential_field_count', 'external_form_count',
        'external_link_count', 'suspicious_external_link_count', 'misleading_anchor_count']
      if (signalCounts.some((key) => typeof signalRecord[key] !== 'number') ||
        !Array.isArray(signalRecord.credential_indicators) || !signalRecord.credential_indicators.every((item) => typeof item === 'string') ||
        !Array.isArray(signalRecord.examples) || !signalRecord.examples.every((item) => typeof item === 'string')) {
        throw new ApiError('The inspection service returned invalid inspection findings.')
      }
    } else if (typeof body.reason !== 'string') {
      throw new ApiError('The inspection service returned no status reason.')
    }
    return body as unknown as WebsiteInspection
  } finally {
    window.clearTimeout(timeout)
    signal?.removeEventListener('abort', abort)
  }
}
