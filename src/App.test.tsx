import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { historyPagePayload } from './test/fixtures'

afterEach(() => {
  cleanup()
  window.history.replaceState({}, '', '/')
  vi.unstubAllGlobals()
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
  it('navigates to Email, History, and About from the sidebar', async () => {
    prepareBrowserNavigation()
    const user = userEvent.setup()
    render(<App />)

    await user.click(screen.getByRole('link', { name: /Email screening/ }))
    expect(screen.getByRole('heading', { name: 'Screen the links in a message.' })).toBeTruthy()

    await user.click(screen.getByRole('link', { name: /History/ }))
    await waitFor(() => expect(screen.getByText('NO SAVED RECORDS')).toBeTruthy())

    await user.click(screen.getByRole('link', { name: /About/ }))
    expect(screen.getByRole('heading', { name: 'A URL classifier, with its limits in view.' })).toBeTruthy()
  })
})
