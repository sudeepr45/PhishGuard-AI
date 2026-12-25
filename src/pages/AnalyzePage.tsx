import { useState, type FormEvent } from 'react'
import { AnalysisResultView } from '../components/analysis/AnalysisResultView'
import { AnalysisSourceSelector, type AnalysisSource } from '../components/analysis/AnalysisSourceSelector'
import { EmailAnalysisPage } from './EmailAnalysisPage'
import { WebsiteInspectionPage } from './WebsiteInspectionPage'
import { analyzeUrl, ApiError, validateUrlInput, type UrlAnalysis } from '../services/urlAnalysis'
import { PUBLIC_DEMO_MODE } from '../runtimeConfig'
import type { WebsiteInspectionCapability } from '../services/serviceCapabilities'
import { checkThreatIntel, type ThreatIntelResult } from '../services/threatIntel'
import './AnalyzePage.css'

type Props = {
  initialUrl?: string
  initialResult?: UrlAnalysis
  websiteInspectionCapability?: WebsiteInspectionCapability | 'checking'
}
type State = 'idle' | 'invalid' | 'loading' | 'success' | 'error'
const examples = ['https://example.com/account', 'https://accounts.google.com/signin']

export function AnalyzePage({ initialUrl = '', initialResult, websiteInspectionCapability = 'unknown' }: Props) {
  const [source, setSource] = useState<AnalysisSource>('url')
  const [url, setUrl] = useState(initialUrl)
  const [state, setState] = useState<State>(initialResult ? 'success' : 'idle')
  const [error, setError] = useState('')
  const [validationError, setValidationError] = useState('')
  const [result, setResult] = useState<UrlAnalysis | null>(initialResult ?? null)
  const [reputation, setReputation] = useState<ThreatIntelResult | null>(null)
  const [reputationState, setReputationState] = useState<'idle' | 'loading' | 'success' | 'error'>('idle')
  const [reputationError, setReputationError] = useState('')

  function changeUrl(value: string) {
    setUrl(value); setState('idle'); setError(''); setValidationError(''); setResult(null)
    setReputation(null); setReputationState('idle'); setReputationError('')
  }

  async function runReputationCheck() {
    if (!result || reputationState === 'loading') return
    setReputationState('loading'); setReputation(null); setReputationError('')
    try { setReputation(await checkThreatIntel(result.normalized_url)); setReputationState('success') }
    catch (cause) { setReputationError(cause instanceof Error ? cause.message : 'Lookup failed.'); setReputationState('error') }
  }

  async function runAnalysis(value: string) {
    const validation = validateUrlInput(value)
    if (validation) { setValidationError(validation); setState('invalid'); setResult(null); return }
    setState('loading'); setError(''); setValidationError(''); setResult(null)
    try { setResult(await analyzeUrl(value.trim())); setState('success') }
    catch (caught) {
      const message = caught instanceof Error ? caught.message : 'Analysis failed. Try again.'
      if (caught instanceof ApiError && caught.status === 422) { setValidationError(message); setState('invalid') }
      else { setError(message); setState('error') }
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (state !== 'loading') void runAnalysis(url)
  }

  if (source === 'email') return <EmailAnalysisPage onSelectSource={setSource} />
  if (source === 'website') return <WebsiteInspectionPage onSelectSource={setSource} />

  return <div className="analysis-page">
    <header className="page-hero analysis-hero">
      <div className="eyebrow"><span className="eyebrow-line" /> URL ANALYSIS</div>
      <p className="kicker">EXAMINE A LINK</p>
      <h1>Read the URL before you follow it.</h1>
      <p className="page-lede">Submit an HTTP(S) address for the selected URL classifier. The destination is not opened or checked live.</p>
    </header>

    <section className="analysis-input-panel content-card" aria-labelledby="analysis-input-title">
      <div className="card-heading"><span className="section-index">INPUT</span><h2 id="analysis-input-title">URL to examine</h2></div>
      <AnalysisSourceSelector selected="url" onSelect={setSource} websiteInspectionCapability={websiteInspectionCapability} />
      <form className="workspace-form" onSubmit={submit} noValidate>
        <label htmlFor="analysis-source-input" className="workspace-input-label">HTTP OR HTTPS URL</label>
        <input id="analysis-source-input" type="text" inputMode="url" value={url} onChange={(event) => changeUrl(event.target.value)}
          placeholder="https://example.com/login" autoComplete="url" aria-invalid={state === 'invalid'}
          aria-describedby={state === 'invalid' ? 'analysis-input-hint analysis-input-error' : 'analysis-input-hint'} />
        <p id="analysis-input-hint" className="workspace-hint">{PUBLIC_DEMO_MODE ? 'Public demo URL records are stored in this browser only and are never sent to the API history service.' : 'Successful URL analyses are saved in this installation’s local history.'} A scheme-less host is treated as HTTPS.</p>
        {state === 'invalid' && <p id="analysis-input-error" className="validation-message" role="alert">{validationError}</p>}
        <button type="submit" className="button button-primary workspace-submit" disabled={state === 'loading'}>
          {state === 'loading' ? 'Analyzing…' : 'Analyze URL'} <span aria-hidden="true">→</span>
        </button>
      </form>
      <div className="example-row" aria-label="Example URLs"><span className="example-label">Try an example</span>
        {examples.map((example) => <button className="example-chip" type="button" key={example} onClick={() => changeUrl(example)}>{example.replace('https://', '')}</button>)}
      </div>
    </section>

    <section className={`analysis-status state-${state}`} aria-labelledby="status-title" aria-live="polite">
      <div className="result-state-heading"><span className="section-index">ANALYSIS RESULT</span><h2 id="status-title">
        {state === 'loading' ? 'Checking the URL…' : state === 'success' ? 'The model’s prediction' : state === 'error' ? 'Unable to determine' : state === 'invalid' ? 'Check the URL' : 'Your result will appear here'}
      </h2></div>
      {state === 'loading' && <div className="loading-skeleton" role="status" aria-label="Analyzing URL"><span /><span /><span /></div>}
      {state === 'idle' && <p className="empty-result-copy">Enter a URL above to see the classifier’s prediction, model scores, and evidence.</p>}
      {state === 'invalid' && <div className="inline-error"><p>{validationError}</p><button className="button button-secondary" type="button" onClick={() => setState('idle')}>Edit URL</button></div>}
      {state === 'error' && <div className="inline-error" role="alert"><p>{error}</p><button className="button button-secondary" type="button" onClick={() => void runAnalysis(url)}>Try again</button></div>}
      {result && state === 'success' && <>
        <AnalysisResultView result={result} />
        <section className="threat-intel-panel" aria-labelledby="threat-intel-title">
          <div className="result-state-heading"><span className="section-index">SEPARATE REPUTATION LOOKUP</span><h3 id="threat-intel-title">Google Safe Browsing</h3></div>
          <p>This optional check sends the submitted URL to Google Safe Browsing. Google may use submitted URLs to maintain its service. Results can include false positives and false negatives. The lookup does not change the Logistic Regression prediction or Isolation Forest result.</p>
          <button type="button" className="button button-secondary" onClick={() => void runReputationCheck()} disabled={reputationState === 'loading'}>
            {reputationState === 'loading' ? 'Checking reputation…' : 'Check known threat lists'}
          </button>
          {reputationState === 'loading' && <p role="status">Waiting for the reputation service…</p>}
          {reputationState === 'error' && <p role="alert">{reputationError}</p>}
          {reputation && <div className={`threat-intel-result threat-${reputation.status}`} aria-live="polite">
            <strong>{reputation.status === 'known_threat' ? 'Possible threat-list match' : reputation.status === 'no_match' ? 'No match returned' : reputation.status === 'rate_limited' ? 'Lookup rate limited' : 'Lookup unavailable'}</strong>
            {reputation.status === 'known_threat' && <><p>This URL may match a Google Safe Browsing threat list. Categories: {reputation.threat_types?.join(', ') || 'unspecified'}.</p><p><a href="https://developers.google.com/safe-browsing/v4/advisory" target="_blank" rel="noreferrer">Advisory provided by Google</a></p></>}
            {reputation.status === 'unavailable' && <p>{reputation.reason === 'not_configured' ? 'The backend API key is not configured.' : 'No reputation conclusion is available.'}</p>}
            {reputation.status === 'rate_limited' && <p>The provider quota or rate limit was reached. This is not a clean result.</p>}
            {(reputation.status === 'no_match' || reputation.status === 'known_threat') && <p>{reputation.interpretation}</p>}
          </div>}
        </section>
        <button type="button" className="button button-secondary analyze-another" onClick={() => changeUrl('')}>Analyze another URL</button>
      </>}
    </section>

    <section className="analysis-limitations content-card" aria-labelledby="limits-title">
      <span className="section-index">SCOPE</span><h2 id="limits-title">What this result can tell you</h2>
      <p>The classifier uses 17 URL-string features from the PhiUSIIL dataset. It does not analyze page content or establish that a destination is safe. The optional Google Safe Browsing lookup is a separate reputation check. Treat model output as a research prediction.</p>
    </section>
  </div>
}
