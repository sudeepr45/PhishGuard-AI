import { useState, type FormEvent } from 'react'
import { AnalysisSourceSelector, type AnalysisSource } from '../components/analysis/AnalysisSourceSelector'
import { AnalysisResultView } from '../components/analysis/AnalysisResultView'
import { CopyUrlActions } from '../components/analysis/CopyUrlActions'
import { analyzeEmail, ApiError, type EmailAnalysis, type EmailLinkAnalysis } from '../services/urlAnalysis'

type Props = { onSelectSource: (source: AnalysisSource) => void }
const MAX_EMAIL_BYTES = 256 * 1024
const SAMPLE_EMAIL = `From: Account Team <notice@example.com>
To: reader@example.net
Subject: Please review your account
Date: Mon, 12 Jan 2026 09:00:00 +0000

Hello,

This is sample message text for demonstrating offline link screening.
Review the sample destinations here:
https://example.com/account
https://accounts.google.com/signin

This sample is not a real message. The URLs are sent to the active model only when you choose Screen links.`

export function EmailAnalysisPage({ onSelectSource }: Props) {
  const [email, setEmail] = useState('')
  const [result, setResult] = useState<EmailAnalysis | null>(null)
  const [state, setState] = useState<'idle' | 'loading' | 'success' | 'error' | 'invalid'>('idle')
  const [error, setError] = useState('')

  async function runAnalysis() {
    if (!email.trim()) { setError('Paste email content to analyze.'); setState('invalid'); return }
    if (new TextEncoder().encode(email).length > MAX_EMAIL_BYTES) {
      setError('Email content exceeds the 256 KiB limit.'); setState('invalid'); return
    }
    setState('loading'); setError(''); setResult(null)
    try { setResult(await analyzeEmail(email)); setState('success') }
    catch (cause) {
      setError(cause instanceof ApiError ? cause.message : 'Email screening failed. Try again.')
      setState('error')
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) { event.preventDefault(); void runAnalysis() }
  function freshStart() { setEmail(''); setResult(null); setError(''); setState('idle') }
  function loadSample() { setEmail(SAMPLE_EMAIL); setResult(null); setError(''); setState('idle') }

  return <div className="analysis-page email-analysis-page">
    <header className="page-hero analysis-hero">
      <div className="eyebrow"><span className="eyebrow-line" /> EMAIL SCREENING</div>
      <p className="kicker">OFFLINE URL TRIAGE</p>
      <h1>Screen the links in a message.</h1>
      <p className="page-lede">Paste email content to parse selected headers and check supported links with the existing URL classifier. The email itself is not classified.</p>
    </header>

    <section className="analysis-input-panel content-card" aria-labelledby="email-input-title">
      <div className="card-heading"><span className="section-index">INPUT</span><h2 id="email-input-title">Email content</h2><p>The message and extracted links are transient and are not saved.</p></div>
      <AnalysisSourceSelector selected="email" onSelect={onSelectSource} />
      <form className="workspace-form email-form" onSubmit={submit}>
        <label htmlFor="email-source-input" className="workspace-input-label">RAW EMAIL OR MESSAGE CONTENT</label>
        <textarea id="email-source-input" value={email} onChange={(event) => { setEmail(event.target.value); setState('idle'); setError(''); setResult(null) }}
          placeholder={'From: sender@example.com\nSubject: Please review\n\nPaste the message here…'} maxLength={MAX_EMAIL_BYTES}
          aria-invalid={state === 'invalid'} aria-describedby="email-input-hint" />
        <p id="email-input-hint" className="workspace-hint">Maximum 256 KiB. No links are opened. Sender authentication is not checked.</p>
        {state === 'invalid' && <p className="validation-message" role="alert">{error}</p>}
        <div className="email-form-actions">
          <button type="submit" className="button button-primary workspace-submit" disabled={state === 'loading'}>{state === 'loading' ? 'Screening links…' : 'Screen links'} <span aria-hidden="true">→</span></button>
          <button type="button" className="button button-secondary sample-button" onClick={loadSample} disabled={state === 'loading'}>Load sample</button>
        </div>
      </form>
    </section>

    <section className={`analysis-status state-${state}`} aria-live="polite" aria-labelledby="email-result-title">
      <div className="result-state-heading"><span className="section-index">SCREENING RESULT</span><h2 id="email-result-title">{state === 'loading' ? 'Checking extracted links…' : state === 'success' ? 'Link triage' : state === 'error' ? 'Screening unavailable' : state === 'invalid' ? 'Check the input' : 'Results will appear here'}</h2></div>
      {state === 'idle' && <p className="empty-result-copy">Supported links and the selected parsed headers will appear here. Authentication header values are not verified.</p>}
      {state === 'loading' && <div className="loading-skeleton" role="status" aria-label="Screening email links"><span /><span /><span /></div>}
      {state === 'invalid' && <div className="inline-error" role="alert"><p>{error}</p><button className="button button-secondary" type="button" onClick={() => setState('idle')}>Edit message</button></div>}
      {state === 'error' && <div className="inline-error" role="alert"><p>{error}</p><button className="button button-secondary" type="button" onClick={() => void runAnalysis()}>Try again</button></div>}
      {result && state === 'success' && <EmailResult result={result} onReset={freshStart} />}
    </section>

    <section className="analysis-limitations content-card"><span className="section-index">SCOPE</span><h2>URL screening is not email classification</h2><p>The service does not verify SPF, DKIM, or DMARC, authenticate sender headers, fetch destinations, or determine whether the email itself is malicious. A legitimate link prediction does not establish that a message is safe.</p></section>
  </div>
}

function EmailResult({ result, onReset }: { result: EmailAnalysis; onReset: () => void }) {
  const links = [...result.links].sort((left, right) => Number(right.prediction === 'phishing') - Number(left.prediction === 'phishing'))
  return <div className="email-result">
    <p className="email-triage-summary">{result.triage_summary}</p>
    <div className="email-counts" aria-label="Link screening totals"><span>{result.extracted_link_count} supported links</span><span>{result.phishing_link_count} phishing predictions</span><span>{result.legitimate_link_count} legitimate predictions</span></div>
    {!!links.length && <div className="email-link-list" aria-label="Screened links">{links.map((link, index) => <EmailLink key={`${link.normalized_url}-${index}`} link={link} />)}</div>}
    <details className="email-headers-details"><summary>Parsed message details <span>Selected headers and screening scope</span></summary>
      <dl className="email-header-list">{(['From', 'Reply-To', 'Return-Path', 'Subject', 'Date'] as const).map((name) => <div key={name}><dt>{name}</dt><dd>{result.headers[name] || 'Not present'}</dd></div>)}<div><dt>Received headers</dt><dd>{result.received_header_count}</dd></div></dl>
      <section className="email-auth-warning"><h3>Authentication-Results · unverified</h3><p>{result.authentication_results_warning}</p>{result.authentication_results.length ? <ul>{result.authentication_results.map((item, index) => <li key={index}>{item}</li>)}</ul> : <p>No Authentication-Results header was present.</p>}</section>
      {!!result.unsupported_links.length && <section className="email-unsupported"><h3>Links not screened</h3>{result.unsupported_links.map((item, index) => <p key={index}><code>{item.value}</code><span>{item.reason}</span></p>)}</section>}
      {result.truncated && <p className="email-warning">Input processing reached a configured part, content, or link limit. Some content may not be represented.</p>}
      <p className="email-limitations-note">{result.limitations}</p>
    </details>
    <button type="button" className="button button-secondary analyze-another" onClick={onReset}>Clear and screen another email</button>
  </div>
}

function EmailLink({ link }: { link: EmailLinkAnalysis }) {
  const phishing = link.prediction === 'phishing'
  return <article className={`email-link-card${phishing ? ' email-link-flagged' : ''}`}>
    <div className="email-link-topline"><span className={`verdict-badge ${phishing ? 'badge-phishing' : 'badge-legitimate'}`}>{phishing ? 'PHISHING PREDICTION' : 'LEGITIMATE PREDICTION'}</span><small>From {link.sources.join(' and ').replace('_', ' ')}</small></div>
    <code className="email-link-url">{link.normalized_url}</code>
    <p>{phishing ? 'The URL model classified this extracted address as phishing. Verify it through a known, trusted route.' : 'The URL model did not find a phishing pattern in this address. This does not establish that the email is safe.'}</p>
    <CopyUrlActions url={link.normalized_url} />
    <details className="email-link-details"><summary>Technical details <span>Model evidence for this URL</span></summary>
      <AnalysisResultView result={{ ...link, model_scope: 'URL text only; the destination was not fetched.', interpretation: 'This is a URL model prediction, not a conclusion about the email.' }} />
    </details>
  </article>
}
