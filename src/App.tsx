import { useEffect, useState } from 'react'
import { AppShell } from './components/layout/AppShell'
import { AboutPage } from './pages/AboutPage'
import { AnalyzePage } from './pages/AnalyzePage'
import { EmailAnalysisPage } from './pages/EmailAnalysisPage'
import { WebsiteInspectionPage } from './pages/WebsiteInspectionPage'
import { HistoryPage } from './pages/HistoryPage'
import { HomePage } from './pages/HomePage'
import { analyzeUrl, type UrlAnalysis } from './services/urlAnalysis'
import { getWebsiteInspectionCapability, type WebsiteInspectionCapability } from './services/serviceCapabilities'
import { WEBSITE_INSPECTION_UI_ALLOWED } from './runtimeConfig'
import './App.css'

function currentPath() {
  return window.location.pathname.replace(/\/$/, '') || '/'
}

function App() {
  const [requestedPath, setPath] = useState(currentPath)
  const [websiteInspectionCapability, setWebsiteInspectionCapability] = useState<WebsiteInspectionCapability | 'checking'>(
    WEBSITE_INSPECTION_UI_ALLOWED ? 'checking' : 'disabled',
  )
  const path = requestedPath === '/inspect' && websiteInspectionCapability !== 'available' &&
    websiteInspectionCapability !== 'checking' ? '/analyze' : requestedPath
  const [initialUrl, setInitialUrl] = useState('')
  const [initialResult, setInitialResult] = useState<UrlAnalysis | null>(null)

  useEffect(() => {
    if (!WEBSITE_INSPECTION_UI_ALLOWED) return
    let active = true
    void getWebsiteInspectionCapability().then((capability) => {
      if (!active) return
      setWebsiteInspectionCapability(capability)
    })
    return () => { active = false }
  }, [])

  useEffect(() => {
    if (currentPath() !== path) window.history.replaceState({}, '', path)
  }, [path])

  useEffect(() => {
    const onPopState = () => {
      const requestedPath = currentPath()
      const nextPath = requestedPath === '/inspect' && websiteInspectionCapability !== 'available' && websiteInspectionCapability !== 'checking'
        ? '/analyze' : requestedPath
      if (nextPath !== requestedPath) window.history.replaceState({}, '', nextPath)
      setPath(nextPath)
      if (!nextPath.startsWith('/analyze')) {
        setInitialUrl('')
        setInitialResult(null)
      }
    }
    window.addEventListener('popstate', onPopState)
    return () => window.removeEventListener('popstate', onPopState)
  }, [websiteInspectionCapability])

  function navigate(to: string) {
    const hashIndex = to.indexOf('#')
    const targetPath = hashIndex >= 0 ? to.slice(0, hashIndex) || '/' : to
    const targetHash = hashIndex >= 0 ? to.slice(hashIndex + 1) : ''
    const safePath = targetPath === '/inspect' && websiteInspectionCapability !== 'available'
      ? '/analyze' : targetPath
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
    ? <AnalyzePage initialUrl={initialUrl} initialResult={initialResult ?? undefined} websiteInspectionCapability={websiteInspectionCapability} />
    : path === '/email'
      ? <EmailAnalysisPage websiteInspectionCapability={websiteInspectionCapability} onSelectSource={(source) => navigate(source === 'url' ? '/analyze' : source === 'website' ? '/inspect' : '/email')} />
    : path === '/inspect' && websiteInspectionCapability === 'available'
      ? <WebsiteInspectionPage onSelectSource={(source) => navigate(source === 'url' ? '/analyze' : source === 'email' ? '/email' : '/inspect')} />
    : path === '/inspect' && websiteInspectionCapability === 'checking'
      ? <p className="feature-capability-status" role="status">Checking whether website inspection is available from this API…</p>
    : path === '/history' || historyMatch
      ? <HistoryPage analysisId={historyMatch ? Number(historyMatch[1]) : undefined} navigate={navigate} />
      : path === '/about'
        ? <AboutPage />
        : <HomePage navigate={navigate} websiteInspectionCapability={websiteInspectionCapability} onAnalyze={async (mode, value) => {
            if (mode !== 'url' || !value) return
            const response = await analyzeUrl(value)
            setInitialUrl(value)
            setInitialResult(response)
            navigate('/analyze')
          }} />

  return <AppShell currentPath={path} navigate={navigate} websiteInspectionCapability={websiteInspectionCapability}>{page}</AppShell>
}

export default App
