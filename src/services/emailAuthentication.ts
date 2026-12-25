import { API_BASE } from '../runtimeConfig'
import { ApiError } from './urlAnalysis'

export type EmailAuthentication = {
  domain: string
  spf: { status: string; records: string[]; explanation: string }
  dkim: { selector: string; status: string; records: string[]; explanation: string }[]
  dkim_status: string
  dmarc: { status: string; records: string[]; explanation: string }
  message_authentication: { status: string; explanation: string }
  limitations: string[]
}

export async function inspectEmailAuthentication(domain: string, selectors: string[]): Promise<EmailAuthentication> {
  let response: Response
  try {
    response = await fetch(`${API_BASE}/email-authentication`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ domain, selectors }),
    })
  } catch { throw new ApiError('Could not reach the email DNS authentication service.') }
  let body: unknown
  try { body = await response.json() } catch { throw new ApiError('The email DNS service returned invalid JSON.', response.status) }
  if (!response.ok) {
    const detail = typeof body === 'object' && body !== null && 'detail' in body && typeof body.detail === 'string'
      ? body.detail : `Email DNS check returned HTTP ${response.status}.`
    throw new ApiError(detail, response.status)
  }
  if (typeof body !== 'object' || body === null || !('domain' in body) || typeof body.domain !== 'string' ||
    !('spf' in body) || !('dkim' in body) || !Array.isArray(body.dkim) || !('dmarc' in body) ||
    !('message_authentication' in body) || !('limitations' in body) || !Array.isArray(body.limitations)) {
    throw new ApiError('The email DNS service returned an unexpected response.')
  }
  return body as EmailAuthentication
}
