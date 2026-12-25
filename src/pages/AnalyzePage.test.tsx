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

    expect(await screen.findByRole('heading', { name: 'Analysis unavailable' })).toBeTruthy()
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
})
