import { cleanup, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { EmailAnalysisPage } from './EmailAnalysisPage'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const emailResponse = {
  headers: { From: 'sender@example.com', 'Reply-To': null, 'Return-Path': null, Subject: 'Hello', Date: null },
  authentication_results: [], authentication_results_warning: 'Unverified header text.',
  received_header_count: 0, extracted_link_count: 0, phishing_link_count: 0, legitimate_link_count: 0,
  unsupported_links: [], links: [], truncated: false, mime_parts_examined: 1,
  triage_summary: 'No supported links found.', limitations: 'No link safety conclusion.',
  email_classification: { status: 'available', prediction: 'phishing', phishing_score: 0.83,
    legitimate_score: 0.17, decision_threshold: 0.5, model_version: 'email-text-1',
    model_algorithm: 'tfidf_logistic_regression', interpretation: 'Text signal only.' },
}

describe('EmailAnalysisPage', () => {
  it('shows the independent email classifier and domain DNS states', async () => {
    const dnsResponse = {
      domain: 'example.com',
      spf: { status: 'present', records: ['v=spf1 -all'], explanation: 'Policy present.' },
      dkim: [{ selector: 'google', status: 'missing', records: [], explanation: 'Selector not found.' }],
      dkim_status: 'checked_selectors',
      dmarc: { status: 'unavailable', records: [], explanation: 'Resolver timed out; DMARC status is unknown.' },
      message_authentication: { status: 'not_verified', explanation: 'DNS policy does not verify a particular message.' },
      limitations: ['A DNS timeout is unavailable, not a failure.'],
    }
    const fetchMock = vi.fn()
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => emailResponse } as Response)
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => dnsResponse } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<EmailAnalysisPage onSelectSource={vi.fn()} />)
    await user.type(screen.getByLabelText('RAW EMAIL OR MESSAGE CONTENT'), 'Subject: test{enter}{enter}Plain text')
    await user.click(screen.getByRole('button', { name: 'Screen links' }))
    expect(await screen.findByText('Separate email-text classifier')).toBeTruthy()
    expect(screen.getByText(/Phishing text prediction/)).toBeTruthy()
    await user.type(screen.getByLabelText('SENDER DOMAIN'), 'example.com')
    await user.type(screen.getByLabelText('DKIM SELECTOR(S), OPTIONAL'), 'google')
    await user.click(screen.getByRole('button', { name: 'Inspect domain records' }))
    expect(await screen.findByText('Resolver timed out; DMARC status is unknown.')).toBeTruthy()
    expect(screen.getByText(/not_verified/)).toBeTruthy()
    expect(fetchMock.mock.calls[1][0]).toBe('/api/email-authentication')
  })
})
