import { useEffect, useState } from 'react'

function defangUrl(value: string) {
  const parsed = new URL(value)
  const protocol = parsed.protocol === 'https:' ? 'hxxps://' : 'hxxp://'
  const hostname = parsed.hostname.replaceAll('.', '[.]')
  const credentials = parsed.username
    ? `${parsed.username}${parsed.password ? `:${parsed.password}` : ''}@`
    : ''
  return `${protocol}${credentials}${hostname}${parsed.port ? `:${parsed.port}` : ''}${parsed.pathname}${parsed.search}${parsed.hash}`
}

export function CopyUrlActions({ url }: { url: string }) {
  const [notice, setNotice] = useState('')

  useEffect(() => {
    if (!notice) return
    const timeout = window.setTimeout(() => setNotice(''), 2600)
    return () => window.clearTimeout(timeout)
  }, [notice])

  async function copy(value: string, label: string) {
    try {
      await navigator.clipboard.writeText(value)
      setNotice(`${label} copied.`)
    } catch {
      setNotice('Clipboard access is unavailable in this browser.')
    }
  }

  return <div className="copy-actions">
    <button type="button" className="copy-button" onClick={() => void copy(url, 'URL')}>Copy URL</button>
    <button type="button" className="copy-button" onClick={() => void copy(defangUrl(url), 'Defanged URL')}>Copy defanged URL</button>
    {notice && <span className="copy-toast" aria-live="polite" role="status">{notice}</span>}
  </div>
}
