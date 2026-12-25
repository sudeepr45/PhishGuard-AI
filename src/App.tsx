import { useEffect, useState } from 'react'
import { AppShell } from './components/layout/AppShell'
import { AboutPage } from './pages/AboutPage'
import { AnalyzePage } from './pages/AnalyzePage'
import { EmailAnalysisPage } from './pages/EmailAnalysisPage'
import { WebsiteInspectionPage } from './pages/WebsiteInspectionPage'
import { HistoryPage } from './pages/HistoryPage'
import { HomePage } from './pages/HomePage'
import { analyzeUrl, type UrlAnalysis } from './services/urlAnalysis'
import { PUBLIC_DEMO_MODE, WEBSITE_INSPECTION_ENABLED } from './runtimeConfig'
import './App.css'

function currentPath() {
  return window.location.pathname.replace(/\/$/, '') || '/'
}

function accessiblePath() {
  const path = currentPath()
  if (PUBLIC_DEMO_MODE && (path === '/history' || path.startsWith('/history/'))) {
    window.history.replaceState({}, '', '/analyze')
    return '/analyze'
  }
  if (!WEBSITE_INSPECTION_ENABLED && path === '/inspect') {
    window.history.replaceState({}, '', '/analyze')
    return '/analyze'
  }
  return path
}

function App() {
  const [path, setPath] = useState(accessiblePath)
  const [initialUrl, setInitialUrl] = useState('')
  const [initialResult, setInitialResult] = useState<UrlAnalysis | null>(null)

  useEffect(() => {
    const onPopState = () => {
      const nextPath = accessiblePath()
      setPath(nextPath)
      if (!nextPath.startsWith('/analyze')) {
        setInitialUrl('')
        setInitialResult(null)
      }
    }
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [])

  function navigate(to: string) {
    const hashIndex = to.indexOf('#')
    const targetPath = hashIndex >= 0 ? to.slice(0, hashIndex) || '/' : to
    const targetHash = hashIndex >= 0 ? to.slice(hashIndex + 1) : ''
    const safePath = (PUBLIC_DEMO_MODE && (targetPath === '/history' || targetPath.startsWith('/history/'))) ||
      (!WEBSITE_INSPECTION_ENABLED && targetPath === '/inspect') ? '/analyze' : targetPath
    const destination = `${safePath}${targetHash ? `#${targetHash}` : ''}`
    if (safePath === path && !targetHash) return
    if (!safePath.startsWith('/analyze')) {
      setInitialUrl('')
      setInitialResult(null)
    }
    window.history.pushState({}, '', destination)
    setPath(safePath)
    const behavior = window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'
    if (targetHash) {
      window.setTimeout(() => document.getElementById(decodeURIComponent(targetHash))?.scrollIntoView({ behavior }), 0)
    } else window.scrollTo({ top: 0, behavior })
  }

  const historyMatch = path.match(/^\/history\/(\d+)$/)
  const page = path === '/analyze'
    ? <AnalyzePage initialUrl={initialUrl} initialResult={initialResult ?? undefined} />
    : path === '/email'
      ? <EmailAnalysisPage onSelectSource={(source) => navigate(source === 'url' ? '/analyze' : source === 'website' ? '/inspect' : '/email')} />
    : path === '/inspect' && WEBSITE_INSPECTION_ENABLED
      ? <WebsiteInspectionPage onSelectSource={(source) => navigate(source === 'url' ? '/analyze' : source === 'email' ? '/email' : '/inspect')} />
    : path === '/history' || historyMatch
      ? <HistoryPage analysisId={historyMatch ? Number(historyMatch[1]) : undefined} navigate={navigate} />
      : path === '/about'
        ? <AboutPage />
        : <HomePage navigate={navigate} onAnalyze={async (mode, value) => {
            if (mode !== 'url' || !value) return
            const response = await analyzeUrl(value)
            setInitialUrl(value)
            setInitialResult(response)
            navigate('/analyze')
          }} />

  return <AppShell currentPath={path} navigate={navigate}>{page}</AppShell>
}

export default App
