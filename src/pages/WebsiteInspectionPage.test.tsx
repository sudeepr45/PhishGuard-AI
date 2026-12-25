import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { WebsiteInspectionPage } from './WebsiteInspectionPage'

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

const onSelectSource = vi.fn()
const inspected = {
  status: 'inspected', requested_url: 'https://example.com/login', final_url: 'https://example.com/login',
  https_requested: true, https_final: true, redirect_count: 0, redirects: [], http_status: 200,
  title: 'Example login', credential_collection_indicated: true,
  signals: { form_count: 1, password_field_count: 1, credential_field_count: 1, external_form_count: 1,
    external_link_count: 2, suspicious_external_link_count: 1, misleading_anchor_count: 1,
    credential_indicators: ['password_input'], examples: ['trusted.example → different.example'] },
  limitations: ['JavaScript was not executed.', 'No page can be declared safe.'],
}

describe('WebsiteInspectionPage', () => {
  it('validates malformed input without sending a request', async () => {
    const fetchMock = vi.fn()
    vi.stubGlobal('fetch', fetchMock)
    render(<WebsiteInspectionPage onSelectSource={onSelectSource} />)
    await userEvent.click(screen.getByRole('button', { name: /Inspect website/ }))
    expect(screen.getByRole('alert').textContent).toMatch(/Enter a website URL/)
    expect(fetchMock).not.toHaveBeenCalled()
  })

  it('renders inspection observations separately from a safety verdict', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => inspected } as Response))
    render(<WebsiteInspectionPage onSelectSource={onSelectSource} />)
    await userEvent.type(screen.getByLabelText('HTTP OR HTTPS URL'), 'https://example.com/login')
    await userEvent.click(screen.getByRole('button', { name: /Inspect website/ }))
    expect(await screen.findByRole('heading', { name: 'Page signals observed' })).toBeTruthy()
    expect(screen.getByText('External forms with credential fields').nextSibling?.textContent).toBe('1')
    expect(screen.getByText(/do not establish whether the website is safe/i)).toBeTruthy()
    expect(screen.getByText('JavaScript was not executed.')).toBeTruthy()
  })

  it('shows blocked checks without describing them as negative findings', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, json: async () => ({
      status: 'blocked', requested_url: null, reason: 'restricted_address', limitations: ['Not fetched.'],
    }) } as Response))
    render(<WebsiteInspectionPage onSelectSource={onSelectSource} />)
    fireEvent.change(screen.getByLabelText('HTTP OR HTTPS URL'), { target: { value: 'https://127.0.0.1/' } })
    await userEvent.click(screen.getByRole('button', { name: /Inspect website/ }))
    expect(await screen.findByRole('heading', { name: 'Inspection blocked by policy' })).toBeTruthy()
    expect(screen.getByText(/No page findings are available/)).toBeTruthy()
  })
})
