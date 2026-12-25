import { useState, type FormEvent } from 'react'
import { AnalysisSourceSelector, type AnalysisSource } from '../components/analysis/AnalysisSourceSelector'
import { ApiError } from '../services/urlAnalysis'
import { inspectWebsite, validateInspectionUrl, type WebsiteInspection } from '../services/websiteInspection'

type Props = { onSelectSource: (source: AnalysisSource) => void }
type State = 'idle' | 'invalid' | 'loading' | 'success' | 'error'

export function WebsiteInspectionPage({ onSelectSource }: Props) {
  const [url, setUrl] = useState('')
  const [result, setResult] = useState<WebsiteInspection | null>(null)
  const [state, setState] = useState<State>('idle')
  const [error, setError] = useState('')

  async function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const validation = validateInspectionUrl(url)
    if (validation) { setError(validation); setState('invalid'); setResult(null); return }
    setState('loading'); setError(''); setResult(null)
    try { setResult(await inspectWebsite(url.trim())); setState('success') }
    catch (cause) { setError(cause instanceof ApiError ? cause.message : 'Website inspection failed. Try again.'); setState('error') }
  }

  return <div className="analysis-page website-inspection-page">
    <header className="page-hero analysis-hero">
      <div className="eyebrow"><span className="eyebrow-line" /> STATIC WEBSITE INSPECTION</div>
      <p className="kicker">BOUNDED LIVE HTML CHECK</p>
      <h1>Inspect page signals without interacting.</h1>
      <p className="page-lede">The backend requests limited HTTP(S) HTML, checks visible forms and links, and does not execute page scripts or submit forms.</p>
    </header>

    <section className="analysis-input-panel content-card" aria-labelledby="inspection-input-title">
      <div className="card-heading"><span className="section-index">INPUT</span><h2 id="inspection-input-title">Website to inspect</h2>
        <p>Only standard HTTP and HTTPS ports are supported. Private and local network destinations are blocked.</p></div>
      <AnalysisSourceSelector selected="website" onSelect={onSelectSource} websiteInspectionCapability="available" />
      <form className="workspace-form" onSubmit={inspect} noValidate>
        <label htmlFor="website-inspection-url" className="workspace-input-label">HTTP OR HTTPS URL</label>
        <input id="website-inspection-url" type="url" inputMode="url" autoComplete="url" value={url}
          onChange={(event) => { setUrl(event.target.value); setState('idle'); setError(''); setResult(null) }}
          placeholder="https://example.com/login" aria-invalid={state === 'invalid'}
          aria-describedby={state === 'invalid' ? 'website-inspection-hint website-inspection-error' : 'website-inspection-hint'} />
        <p id="website-inspection-hint" className="workspace-hint">The destination may receive a basic GET request. Forms are never submitted and no response is saved.</p>
        {state === 'invalid' && <p id="website-inspection-error" className="validation-message" role="alert">{error}</p>}
        <button type="submit" className="button button-primary workspace-submit" disabled={state === 'loading'}>
          {state === 'loading' ? 'Inspecting page…' : 'Inspect website'} <span aria-hidden="true">→</span>
        </button>
      </form>
    </section>

    <section className={`analysis-status state-${state}`} aria-live="polite" aria-labelledby="website-inspection-result-title">
      <div className="result-state-heading"><span className="section-index">INSPECTION RESULT</span>
        <h2 id="website-inspection-result-title">{state === 'loading' ? 'Fetching bounded HTML…' : result?.status === 'inspected' ? 'Page signals observed' : result?.status === 'blocked' ? 'Inspection blocked by policy' : result?.status === 'unavailable' ? 'Page inspection unavailable' : state === 'error' ? 'Unable to inspect page' : state === 'invalid' ? 'Check the URL' : 'Your inspection will appear here'}</h2>
      </div>
      {state === 'loading' && <div className="loading-skeleton" role="status" aria-label="Inspecting website"><span /><span /><span /></div>}
      {state === 'idle' && <p className="empty-result-copy">This check looks for a few static HTML indicators. Missing indicators do not mean a page is benign, and this inspection cannot establish that a website is safe.</p>}
      {(state === 'invalid' || state === 'error') && <div className="inline-error" role={state === 'error' ? 'alert' : undefined}><p>{error}</p><button className="button button-secondary" type="button" onClick={() => setState('idle')}>Edit URL</button></div>}
      {result?.status === 'blocked' && <div className="inspection-notice"><p>The submitted destination did not pass an inspection safety policy. No page findings are available.</p><p>Reason code: <code>{result.reason}</code></p></div>}
      {result?.status === 'unavailable' && <div className="inspection-notice"><p>The page could not be inspected within supported network or content limits. This is an unavailable check, not a negative finding.</p><p>Reason code: <code>{result.reason}</code></p></div>}
      {result && result.status !== 'inspected' && result.redirects && result.redirects.length > 0 && <div className="inspection-list"><h3>Redirect destinations checked</h3><ol>{result.redirects.map((item, index) => <li key={`${index}-${item}`}><code>{item}</code></li>)}</ol></div>}
      {result?.status === 'inspected' && result.signals && <div className="inspection-result">
        <div className="inspection-summary"><span className="verdict-badge">STATIC HTML OBSERVATIONS</span>
          <h3>{result.title || 'Untitled page'}</h3><p>HTTP {result.http_status} · {result.https_final ? 'Final page uses HTTPS' : 'Final page uses HTTP'} · {result.redirect_count} redirect(s)</p>
          <p className="result-research-warning">These indicators are heuristic observations. They do not establish whether the website is safe.</p>
        </div>
        <dl className="inspection-counts">
          <div><dt>Forms</dt><dd>{result.signals.form_count}</dd></div>
          <div><dt>Password fields</dt><dd>{result.signals.password_field_count}</dd></div>
          <div><dt>Credential-related fields</dt><dd>{result.signals.credential_field_count}</dd></div>
          <div><dt>External forms with credential fields</dt><dd>{result.signals.external_form_count}</dd></div>
          <div><dt>External links</dt><dd>{result.signals.external_link_count}</dd></div>
          <div><dt>Suspicious external links</dt><dd>{result.signals.suspicious_external_link_count}</dd></div>
          <div><dt>Misleading domain text indicators</dt><dd>{result.signals.misleading_anchor_count}</dd></div>
        </dl>
        {result.signals.credential_indicators.length > 0 && <div className="inspection-list"><h3>Credential collection indicators</h3><ul>{result.signals.credential_indicators.map((item) => <li key={item}>{item.replaceAll('_', ' ')}</li>)}</ul></div>}
        {result.signals.examples.length > 0 && <div className="inspection-list"><h3>Link examples</h3><ul>{result.signals.examples.map((item) => <li key={item}>{item}</li>)}</ul></div>}
        <p className="inspection-final-url"><strong>Final URL:</strong> <code>{result.final_url}</code></p>
        {result.redirects && result.redirects.length > 0 && <div className="inspection-list"><h3>Redirect destinations</h3><ol>{result.redirects.map((item, index) => <li key={`${index}-${item}`}><code>{item}</code></li>)}</ol></div>}
      </div>}
      {result?.limitations && <div className="inspection-limitations"><h3>Inspection limitations</h3><ul>{result.limitations.map((item) => <li key={item}>{item}</li>)}</ul></div>}
      {result && <button type="button" className="button button-secondary analyze-another" onClick={() => { setUrl(''); setResult(null); setState('idle') }}>Inspect another website</button>}
    </section>
  </div>
}
