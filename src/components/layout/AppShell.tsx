import { useEffect, useState, type ReactNode } from 'react'
import type { WebsiteInspectionCapability } from '../../services/serviceCapabilities'

type AppShellProps = {
  children: ReactNode
  currentPath: string
  navigate: (to: string) => void
  websiteInspectionCapability: WebsiteInspectionCapability | 'checking'
}

const GITHUB_URL = 'https://github.com/sudeepr45/PhishGuard-AI'

const navigation = [
  { label: 'Home', href: '/', mark: 'H' },
  { label: 'URL analysis', href: '/analyze', mark: 'U' },
  { label: 'Email screening', href: '/email', mark: 'E' },
  { label: 'History', href: '/history', mark: 'R' },
  { label: 'About', href: '/about', mark: 'A' },
  { label: 'How it works', href: '/#how-it-works', mark: '?' },
  { label: 'Limitations', href: '/#limitations', mark: '!' },
]

export function AppShell({ children, currentPath, navigate, websiteInspectionCapability }: AppShellProps) {
  const [menuOpen, setMenuOpen] = useState(false)
  const visibleNavigation = [
    ...navigation.slice(0, 2),
    ...(websiteInspectionCapability === 'available' ? [{ label: 'Website inspection', href: '/inspect', mark: 'W' }] : []),
    ...navigation.slice(2),
  ]

  useEffect(() => {
    if (!menuOpen) return
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setMenuOpen(false)
    }
    window.addEventListener('keydown', closeOnEscape)
    return () => window.removeEventListener('keydown', closeOnEscape)
  }, [menuOpen])

  function handleNavigation(event: React.MouseEvent<HTMLAnchorElement>, href: string) {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
    event.preventDefault()
    navigate(href)
    setMenuOpen(false)
  }

  function renderNavigation(className: string) {
    return <nav className={className} aria-label="Main navigation">
      <span className="side-label">EXPLORE</span>
      {visibleNavigation.map(({ label, href, mark }) => {
        const active = currentPath === href || (href !== '/' && currentPath.startsWith(`${href}/`))
        return <a key={href} href={href} onClick={(event) => handleNavigation(event, href)}
          className={`side-nav-link${active ? ' is-active' : ''}`} aria-current={active ? 'page' : undefined}>
          <span className="nav-mark" aria-hidden="true">{mark}</span><span>{label}</span>
        </a>
      })}
      <span className="side-label side-label-spaced">PROJECT</span>
      <a className="side-nav-link" href={GITHUB_URL} target="_blank" rel="noreferrer">
        <span className="nav-mark nav-mark-arrow" aria-hidden="true">↗</span><span>GitHub</span>
      </a>
    </nav>
  }

  return <div className="app-shell">
    <header className="site-header">
      <div className="header-inner">
        <button className="menu-toggle" type="button" aria-label={menuOpen ? 'Close navigation menu' : 'Open navigation menu'}
          aria-expanded={menuOpen} aria-controls="mobile-navigation" onClick={() => setMenuOpen((open) => !open)}>
          <span /><span /><span />
        </button>
        <a className="wordmark" href="/" onClick={(event) => handleNavigation(event, '/')} aria-label="PhishGuard AI home">
          <span className="wordmark-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" role="img"><path d="M12 2.8 20 6v5.7c0 4.7-3.2 7.8-8 9.5-4.8-1.7-8-4.8-8-9.5V6l8-3.2Z" /><path d="m8.4 12.1 2.3 2.3 4.9-5" /></svg>
          </span>
          <span className="wordmark-name">PHISHGUARD <span>AI</span></span>
        </a>
        <div className="header-context"><span className="header-context-dot" /> URL research prototype</div>
      </div>
    </header>

    {menuOpen && <button className="drawer-scrim" type="button" aria-label="Close navigation menu" onClick={() => setMenuOpen(false)} />}
    <div className="site-layout">
      <aside className={`left-sidebar${menuOpen ? ' drawer-open' : ''}`} id="mobile-navigation">
        <div className="sidebar-mobile-heading"><span>PHISHGUARD AI</span><button type="button" aria-label="Close navigation menu" onClick={() => setMenuOpen(false)}>×</button></div>
        {renderNavigation('side-navigation')}
        <div className="sidebar-note"><span className="sidebar-note-label">A NOTE ON RESULTS</span><p>Model outputs are research signals. They cannot guarantee that a link is safe or malicious.</p></div>
      </aside>

      <main id="main-content" className="page-container" key={currentPath}>{children}</main>

      <aside className="right-sidebar" aria-label="Project information">
        <section className="side-info-card side-about">
          <span className="side-label">ABOUT THE PROJECT</span>
          <h2>Understand a URL before you trust it.</h2>
          <p>PhishGuard AI classifies URL text with a machine-learning model and shows the evidence behind its result.</p>
          <a href="/about" onClick={(event) => handleNavigation(event, '/about')}>How it works <span aria-hidden="true">→</span></a>
        </section>
        <section className="side-info-card">
          <span className="side-label">WHAT IT CHECKS</span>
          <ul className="side-check-list"><li>17 URL structure measurements</li><li>Logistic Regression prediction</li><li>Separate structural novelty signal</li></ul>
        </section>
        <section className="side-info-card side-good-to-know">
          <span className="side-label">GOOD TO KNOW</span>
          <p>Destinations are not opened. Scores are uncalibrated model estimates, not probabilities.</p>
        </section>
        <section className="side-info-card side-limit-card">
          <span className="side-label">LIMITATIONS</span>
          <p>Live reputation is optional and external. DNS policy checks do not authenticate a message; static inspection does not execute a browser.</p>
          <a href="/about#limitations" onClick={(event) => handleNavigation(event, '/about#limitations')}>Read limitations <span aria-hidden="true">→</span></a>
        </section>
      </aside>
    </div>

    <footer className="site-footer"><div className="footer-inner">
      <a className="footer-brand" href="/" onClick={(event) => handleNavigation(event, '/')}>PHISHGUARD AI</a>
      <span>A URL classification research prototype</span>
      <a href={GITHUB_URL} target="_blank" rel="noreferrer">Project source <span aria-hidden="true">↗</span></a>
    </div></footer>
  </div>
}
