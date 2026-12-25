import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { CopyUrlActions } from './CopyUrlActions'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('CopyUrlActions', () => {
  it('copies the analyzed URL and shows confirmation', async () => {
    const user = userEvent.setup()
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText } })

    render(<CopyUrlActions url="https://example.com/login" />)
    await user.click(screen.getByRole('button', { name: 'Copy URL' }))

    expect(writeText).toHaveBeenCalledWith('https://example.com/login')
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('URL copied.'))
  })

  it('copies a defanged URL', async () => {
    const user = userEvent.setup()
    const writeText = vi.fn().mockResolvedValue(undefined)
    Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText } })

    render(<CopyUrlActions url="https://user:pass@example.com:8443/login?next=home#top" />)
    await user.click(screen.getByRole('button', { name: 'Copy defanged URL' }))

    expect(writeText).toHaveBeenCalledWith('hxxps://user:pass@example[.]com:8443/login?next=home#top')
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('Defanged URL copied.'))
  })

  it('reports clipboard failures to the user', async () => {
    const user = userEvent.setup()
    const writeText = vi.fn().mockRejectedValue(new Error('denied'))
    Object.defineProperty(window.navigator, 'clipboard', { configurable: true, value: { writeText } })

    render(<CopyUrlActions url="https://example.com/" />)
    await user.click(screen.getByRole('button', { name: 'Copy URL' }))

    await waitFor(() => expect(screen.getByRole('status').textContent).toMatch(/Clipboard access is unavailable/))
  })
})
