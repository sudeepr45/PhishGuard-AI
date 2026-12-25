import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { historyPagePayload } from './test/fixtures'

afterEach(() => {
  cleanup()
  window.history.replaceState({}, '', '/')
  window.localStorage.clear()
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

function prepareBrowserNavigation(websiteInspectionAvailable = true) {
  window.history.replaceState({}, '', '/')
  vi.stubGlobal('matchMedia', () => ({ matches: true, addListener: vi.fn(), removeListener: vi.fn() }))
  vi.stubGlobal('scrollTo', vi.fn())
  vi.stubGlobal('fetch', vi.fn().mockImplementation((input: RequestInfo | URL) => Promise.resolve({
    ok: true,
    status: 200,
    json: async () => String(input).endsWith('/healthz')
      ? { website_inspection_available: websiteInspectionAvailable }
      : historyPagePayload,
  } as Response)))
}

describe('application navigation', () => {
  it('renders a direct visit when the backend confirms website inspection availability', async () => {
    prepareBrowserNavigation()
    window.history.replaceState({}, '', '/inspect')
    render(<App />)
    expect(await screen.findByRole('heading', { name: 'Inspect page signals without interacting.' })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Website inspection' })).toBeTruthy()
  })

  it('hides and redirects from inspection when the production API reports it disabled', async () => {
    vi.stubEnv('VITE_ENABLE_WEBSITE_INSPECTION', 'true')
    vi.resetModules()
    const { default: AppWithInspectionDisabled } = await import('./App')
    prepareBrowserNavigation(false)
    window.history.replaceState({}, '', '/inspect')
    render(<AppWithInspectionDisabled />)
    await waitFor(() => expect(window.location.pathname).toBe('/analyze'))
    expect(screen.queryByRole('link', { name: 'Website inspection' })).toBeNull()
    expect(screen.queryByRole('heading', { name: 'Inspect page signals without interacting.' })).toBeNull()
    expect(await screen.findByText(/destination-level egress protections and abuse controls/)).toBeTruthy()
  })

  it('lets the frontend opt out even if the API advertises inspection', async () => {
    vi.stubEnv('VITE_ENABLE_WEBSITE_INSPECTION', 'false')
    vi.resetModules()
    const { default: AppWithInspectionOptedOut } = await import('./App')
    prepareBrowserNavigation(true)
    window.history.replaceState({}, '', '/inspect')
    render(<AppWithInspectionOptedOut />)

    await waitFor(() => expect(window.location.pathname).toBe('/analyze'))
    expect(screen.queryByRole('link', { name: 'Website inspection' })).toBeNull()
  })

  it('keeps browser-local history available in public-demo mode without requesting backend history', async () => {
    vi.stubEnv('VITE_PUBLIC_DEMO', 'true')
    vi.resetModules()
    const { default: PublicDemoApp } = await import('./App')
    prepareBrowserNavigation(false)
    window.history.replaceState({}, '', '/history')
    render(<PublicDemoApp />)

    expect(screen.getByRole('link', { name: 'History' })).toBeTruthy()
    expect(await screen.findByText('NO SAVED RECORDS')).toBeTruthy()
    const fetchMock = vi.mocked(fetch)
    expect(fetchMock.mock.calls.map(([input]) => String(input))).toEqual(['/api/healthz'])
  })

  it('navigates to Email, History, and About from the sidebar', async () => {
    prepareBrowserNavigation()
    const user = userEvent.setup()
    render(<App />)

    await user.click(screen.getByRole('link', { name: /Email screening/ }))
    expect(screen.getByRole('heading', { name: 'Inspect the message and its links.' })).toBeTruthy()

    await user.click(screen.getByRole('link', { name: /History/ }))
    await waitFor(() => expect(screen.getByText('NO SAVED RECORDS')).toBeTruthy())

    await user.click(screen.getByRole('link', { name: /About/ }))
    expect(screen.getByRole('heading', { name: 'A URL classifier, with its limits in view.' })).toBeTruthy()
  })
})
