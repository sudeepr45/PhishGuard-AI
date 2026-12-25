import { useState, type FormEvent } from 'react'
import { AnalysisResultView } from '../components/analysis/AnalysisResultView'
import { AnalysisSourceSelector, type AnalysisSource } from '../components/analysis/AnalysisSourceSelector'
import { EmailAnalysisPage } from './EmailAnalysisPage'
import { analyzeUrl, ApiError, validateUrlInput, type UrlAnalysis } from '../services/urlAnalysis'
import { PUBLIC_DEMO_MODE } from '../runtimeConfig'
import './AnalyzePage.css'

type Props = { initialUrl?: string; initialResult?: UrlAnalysis }
type State = 'idle' | 'invalid' | 'loading' | 'success' | 'error'
const examples = ['https://example.com/account', 'https://accounts.google.com/signin']

export function AnalyzePage({ initialUrl = '', initialResult }: Props) {
  const [source, setSource] = useState<AnalysisSource>('url')
  const [url, setUrl] = useState(initialUrl)
  const [state, setState] = useState<State>(initialResult ? 'success' : 'idle')
  const [error, setError] = useState('')
  const [validationError, setValidationError] = useState('')
  const [result, setResult] = useState<UrlAnalysis | null>(initialResult ?? null)

  function changeUrl(value: string) {
    setUrl(value); setState('idle'); setError(''); setValidationError(''); setResult(null)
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

  return <div className="analysis-page">
    <header className="page-hero analysis-hero">
      <div className="eyebrow"><span className="eyebrow-line" /> URL ANALYSIS</div>
      <p className="kicker">EXAMINE A LINK</p>
      <h1>Read the URL before you follow it.</h1>
      <p className="page-lede">Submit an HTTP(S) address for the selected URL classifier. The destination is not opened or checked live.</p>
    </header>

    <section className="analysis-input-panel content-card" aria-labelledby="analysis-input-title">
      <div className="card-heading"><span className="section-index">INPUT</span><h2 id="analysis-input-title">URL to examine</h2></div>
      <AnalysisSourceSelector selected="url" onSelect={setSource} />
      <form className="workspace-form" onSubmit={submit} noValidate>
        <label htmlFor="analysis-source-input" className="workspace-input-label">HTTP OR HTTPS URL</label>
        <input id="analysis-source-input" type="text" inputMode="url" value={url} onChange={(event) => changeUrl(event.target.value)}
          placeholder="https://example.com/login" autoComplete="url" aria-invalid={state === 'invalid'}
          aria-describedby={state === 'invalid' ? 'analysis-input-hint analysis-input-error' : 'analysis-input-hint'} />
        <p id="analysis-input-hint" className="workspace-hint">{PUBLIC_DEMO_MODE ? 'Public demo analyses are not saved.' : 'Successful URL analyses are saved in this installation’s local history.'} A scheme-less host is treated as HTTPS.</p>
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
        {state === 'loading' ? 'Checking the URL…' : state === 'success' ? 'The model’s prediction' : state === 'error' ? 'Analysis unavailable' : state === 'invalid' ? 'Check the URL' : 'Your result will appear here'}
      </h2></div>
      {state === 'loading' && <div className="loading-skeleton" role="status" aria-label="Analyzing URL"><span /><span /><span /></div>}
      {state === 'idle' && <p className="empty-result-copy">Enter a URL above to see the classifier’s prediction, model scores, and evidence.</p>}
      {state === 'invalid' && <div className="inline-error"><p>{validationError}</p><button className="button button-secondary" type="button" onClick={() => setState('idle')}>Edit URL</button></div>}
      {state === 'error' && <div className="inline-error" role="alert"><p>{error}</p><button className="button button-secondary" type="button" onClick={() => void runAnalysis(url)}>Try again</button></div>}
      {result && state === 'success' && <>
        <AnalysisResultView result={result} />
        <button type="button" className="button button-secondary analyze-another" onClick={() => changeUrl('')}>Analyze another URL</button>
      </>}
    </section>

    <section className="analysis-limitations content-card" aria-labelledby="limits-title">
      <span className="section-index">SCOPE</span><h2 id="limits-title">What this result can tell you</h2>
      <p>The classifier uses 17 URL-string features from the PhiUSIIL dataset. It does not analyze page content, check domain reputation, or establish that a destination is safe. Treat the output as a research model prediction.</p>
    </section>
  </div>
}
