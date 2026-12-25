import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { AnalyzePage } from './AnalyzePage'
import { analysisPayload } from '../test/fixtures'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('AnalyzePage request states', () => {
  it('shows LIVE PAGE only after the backend reports inspection available', async () => {
    const user = userEvent.setup()
    render(<AnalyzePage websiteInspectionCapability="available" />)

    await user.click(screen.getByRole('button', { name: 'LIVE PAGE' }))
    expect(screen.getByRole('heading', { name: 'Inspect page signals without interacting.' })).toBeTruthy()
  })

  it('explains why LIVE PAGE is unavailable without exposing a nonfunctional control', () => {
    render(<AnalyzePage websiteInspectionCapability="disabled" />)

    expect(screen.queryByRole('button', { name: 'LIVE PAGE' })).toBeNull()
    expect(screen.getByText(/destination-level egress protections and abuse controls/)).toBeTruthy()
  })

  it('shows an inline validation message for an unsupported scheme', async () => {
    const user = userEvent.setup()
    render(<AnalyzePage />)

    await user.type(screen.getByLabelText('HTTP OR HTTPS URL'), 'ftp://example.com')
    await user.click(screen.getByRole('button', { name: /Analyze URL/ }))

    expect(screen.getByRole('alert').textContent).toMatch(/Use an HTTP or HTTPS URL/)
  })

  it('shows a service error and offers a retry', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')))
    const user = userEvent.setup()
    render(<AnalyzePage />)

    await user.type(screen.getByLabelText('HTTP OR HTTPS URL'), 'https://example.com/')
    await user.click(screen.getByRole('button', { name: /Analyze URL/ }))

    expect(await screen.findByRole('heading', { name: 'Unable to determine' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeTruthy()
  })

  it('shows a successful parsed result from the API', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      status: 200,
      json: async () => analysisPayload,
    } as Response))
    const user = userEvent.setup()
    render(<AnalyzePage />)

    await user.type(screen.getByLabelText('HTTP OR HTTPS URL'), 'https://example.com/')
    await user.click(screen.getByRole('button', { name: /Analyze URL/ }))

    await waitFor(() => expect(screen.getByRole('heading', { name: 'No phishing pattern detected' })).toBeTruthy())
  })

  it('keeps the optional threat-intelligence result separate and distinguishes no match', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({
      status: 'no_match', source: 'Google Safe Browsing',
      interpretation: 'No match was returned; this does not establish safety.',
    }) } as Response)
    vi.stubGlobal('fetch', fetchMock)
    const user = userEvent.setup()
    render(<AnalyzePage initialUrl="https://example.com/" initialResult={analysisPayload} />)
    await user.click(screen.getByRole('button', { name: 'Check known threat lists' }))
    expect(await screen.findByText('No match returned')).toBeTruthy()
    expect(screen.getByText(/does not establish safety/)).toBeTruthy()
    expect(fetchMock.mock.calls[0][0]).toBe('/api/threat-intel')
  })
})
