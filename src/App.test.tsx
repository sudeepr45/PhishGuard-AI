import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { historyPagePayload } from './test/fixtures'

afterEach(() => {
  cleanup()
  window.history.replaceState({}, '', '/')
  vi.unstubAllGlobals()
  vi.unstubAllEnvs()
})

function prepareBrowserNavigation() {
  window.history.replaceState({}, '', '/')
  vi.stubGlobal('matchMedia', () => ({ matches: true, addListener: vi.fn(), removeListener: vi.fn() }))
  vi.stubGlobal('scrollTo', vi.fn())
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
    ok: true,
    status: 200,
    json: async () => historyPagePayload,
  } as Response))
}

describe('application navigation', () => {
  it('renders a direct visit to the website inspection route', () => {
    prepareBrowserNavigation()
    window.history.replaceState({}, '', '/inspect')
    render(<App />)
    expect(screen.getByRole('heading', { name: 'Inspect page signals without interacting.' })).toBeTruthy()
  })

  it('hides direct website inspection when production build config disables it', async () => {
    vi.stubEnv('VITE_ENABLE_WEBSITE_INSPECTION', 'false')
    vi.resetModules()
    const { default: AppWithInspectionDisabled } = await import('./App')
    prepareBrowserNavigation()
    window.history.replaceState({}, '', '/inspect')
    render(<AppWithInspectionDisabled />)
    expect(window.location.pathname).toBe('/analyze')
    expect(screen.queryByRole('link', { name: 'Website inspection' })).toBeNull()
    expect(screen.queryByRole('heading', { name: 'Inspect page signals without interacting.' })).toBeNull()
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
