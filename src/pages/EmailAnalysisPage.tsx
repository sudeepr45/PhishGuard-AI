import { useState, type FormEvent } from 'react'
import { AnalysisSourceSelector, type AnalysisSource } from '../components/analysis/AnalysisSourceSelector'
import { AnalysisResultView } from '../components/analysis/AnalysisResultView'
import { CopyUrlActions } from '../components/analysis/CopyUrlActions'
import { analyzeEmail, ApiError, type EmailAnalysis, type EmailLinkAnalysis } from '../services/urlAnalysis'
import { inspectEmailAuthentication, type EmailAuthentication } from '../services/emailAuthentication'
import type { WebsiteInspectionCapability } from '../services/serviceCapabilities'

type Props = {
  onSelectSource: (source: AnalysisSource) => void
  websiteInspectionCapability?: WebsiteInspectionCapability | 'checking'
}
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

export function EmailAnalysisPage({ onSelectSource, websiteInspectionCapability = 'unknown' }: Props) {
  const [email, setEmail] = useState('')
  const [result, setResult] = useState<EmailAnalysis | null>(null)
  const [state, setState] = useState<'idle' | 'loading' | 'success' | 'error' | 'invalid'>('idle')
  const [error, setError] = useState('')
  const [authDomain, setAuthDomain] = useState('')
  const [authSelectors, setAuthSelectors] = useState('')
  const [authResult, setAuthResult] = useState<EmailAuthentication | null>(null)
  const [authState, setAuthState] = useState<'idle' | 'loading' | 'success' | 'error'>('idle')
  const [authError, setAuthError] = useState('')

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

  async function runAuthenticationCheck(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAuthState('loading'); setAuthError(''); setAuthResult(null)
    try {
      const selectors = authSelectors.split(',').map((selector) => selector.trim()).filter(Boolean)
      setAuthResult(await inspectEmailAuthentication(authDomain, selectors))
      setAuthState('success')
    } catch (cause) {
      setAuthError(cause instanceof ApiError ? cause.message : 'DNS authentication inspection failed.')
      setAuthState('error')
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) { event.preventDefault(); void runAnalysis() }
  function freshStart() { setEmail(''); setResult(null); setError(''); setState('idle') }
  function loadSample() { setEmail(SAMPLE_EMAIL); setResult(null); setError(''); setState('idle') }

  return <div className="analysis-page email-analysis-page">
    <header className="page-hero analysis-hero">
      <div className="eyebrow"><span className="eyebrow-line" /> EMAIL SCREENING</div>
      <p className="kicker">EMAIL TEXT + LINK SCREENING</p>
      <h1>Inspect the message and its links.</h1>
      <p className="page-lede">Paste email content for a separate text-model signal and URL-level link screening. Domain DNS policy checks are a separate action. None of these results authenticates the message.</p>
    </header>

    <section className="analysis-input-panel content-card" aria-labelledby="email-input-title">
      <div className="card-heading"><span className="section-index">INPUT</span><h2 id="email-input-title">Email content</h2><p>The message and extracted links are transient and are not saved.</p></div>
      <AnalysisSourceSelector selected="email" onSelect={onSelectSource} websiteInspectionCapability={websiteInspectionCapability} />
      <form className="workspace-form email-form" onSubmit={submit}>
        <label htmlFor="email-source-input" className="workspace-input-label">RAW EMAIL OR MESSAGE CONTENT</label>
        <textarea id="email-source-input" value={email} onChange={(event) => { setEmail(event.target.value); setState('idle'); setError(''); setResult(null) }}
          placeholder={'From: sender@example.com\nSubject: Please review\n\nPaste the message here…'} maxLength={MAX_EMAIL_BYTES}
          aria-invalid={state === 'invalid'} aria-describedby="email-input-hint" />
        <p id="email-input-hint" className="workspace-hint">Maximum 256 KiB. No links are opened. Message text is handled transiently and is not saved.</p>
        {state === 'invalid' && <p className="validation-message" role="alert">{error}</p>}
        <div className="email-form-actions">
          <button type="submit" className="button button-primary workspace-submit" disabled={state === 'loading'}>{state === 'loading' ? 'Screening links…' : 'Screen links'} <span aria-hidden="true">→</span></button>
          <button type="button" className="button button-secondary sample-button" onClick={loadSample} disabled={state === 'loading'}>Load sample</button>
        </div>
      </form>
    </section>

    <section className="analysis-input-panel content-card email-auth-panel" aria-labelledby="email-auth-check-title">
      <div className="card-heading"><span className="section-index">DOMAIN DNS CHECK</span><h2 id="email-auth-check-title">Inspect SPF, DKIM, and DMARC records</h2>
        <p>This checks DNS policy only. It does not verify authentication on the pasted message.</p></div>
      <form className="workspace-form" onSubmit={runAuthenticationCheck}>
        <label htmlFor="email-auth-domain" className="workspace-input-label">SENDER DOMAIN</label>
        <input id="email-auth-domain" type="text" value={authDomain} onChange={(event) => setAuthDomain(event.target.value)} placeholder="example.com" autoComplete="off" />
        <label htmlFor="email-auth-selectors" className="workspace-input-label">DKIM SELECTOR(S), OPTIONAL</label>
        <input id="email-auth-selectors" type="text" value={authSelectors} onChange={(event) => setAuthSelectors(event.target.value)} placeholder="selector from DKIM-Signature, e.g. google" autoComplete="off" />
        <p className="workspace-hint">Selectors are listed in the message’s DKIM-Signature header as <code>s=…</code>. Separate multiple selectors with commas.</p>
        <button type="submit" className="button button-secondary" disabled={authState === 'loading' || !authDomain.trim()}>{authState === 'loading' ? 'Checking DNS records…' : 'Inspect domain records'}</button>
      </form>
      {authState === 'loading' && <p role="status">Querying DNS with bounded timeouts…</p>}
      {authState === 'error' && <p className="validation-message" role="alert">{authError}</p>}
      {authResult && <EmailAuthResult result={authResult} />}
    </section>

    <section className={`analysis-status state-${state}`} aria-live="polite" aria-labelledby="email-result-title">
      <div className="result-state-heading"><span className="section-index">SCREENING RESULT</span><h2 id="email-result-title">{state === 'loading' ? 'Checking extracted links…' : state === 'success' ? 'Link triage' : state === 'error' ? 'Unable to determine' : state === 'invalid' ? 'Check the input' : 'Results will appear here'}</h2></div>
      {state === 'idle' && <p className="empty-result-copy">Supported links and the selected parsed headers will appear here. Authentication header values are not verified.</p>}
      {state === 'loading' && <div className="loading-skeleton" role="status" aria-label="Screening email links"><span /><span /><span /></div>}
      {state === 'invalid' && <div className="inline-error" role="alert"><p>{error}</p><button className="button button-secondary" type="button" onClick={() => setState('idle')}>Edit message</button></div>}
      {state === 'error' && <div className="inline-error" role="alert"><p>{error}</p><button className="button button-secondary" type="button" onClick={() => void runAnalysis()}>Try again</button></div>}
      {result && state === 'success' && <EmailResult result={result} onReset={freshStart} />}
    </section>

    <section className="analysis-limitations content-card"><span className="section-index">SCOPE</span><h2>Separate email and URL signals have limits</h2><p>The email-text model is a research baseline with a 35% legitimate false-positive rate in independent validation. Link predictions do not classify a message. DNS policy records do not authenticate a particular message, and pasted Authentication-Results headers are unverified. No link is opened.</p></section>
  </div>
}

function EmailAuthResult({ result }: { result: EmailAuthentication }) {
  const records = [
    { name: 'SPF', item: result.spf },
    ...result.dkim.map((item) => ({ name: `DKIM (${item.selector})`, item })),
    { name: 'DKIM selector discovery', item: { status: result.dkim_status, records: [], explanation: result.dkim_status === 'selector_required' ? 'DKIM selectors cannot be listed from DNS; supply one or more selectors.' : 'Only the supplied selectors were checked.' } },
    { name: 'DMARC', item: result.dmarc },
  ]
  return <div className="email-auth-results" aria-live="polite">
    <h3>DNS policy observations for {result.domain}</h3>
    <div className="email-auth-records">{records.map(({ name, item }) => <article className="email-auth-record" key={name}>
      <div><strong>{name}</strong><span className={`auth-status auth-${item.status}`}>{item.status.replaceAll('_', ' ')}</span></div>
      <p>{item.explanation}</p>{item.records.length > 0 && <ul>{item.records.map((record, index) => <li key={index}><code>{record}</code></li>)}</ul>}
    </article>)}</div>
    <p className="email-auth-warning">Message-level authentication: {result.message_authentication.status}. {result.message_authentication.explanation}</p>
    <ul className="email-limitations-note">{result.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
  </div>
}

function EmailResult({ result, onReset }: { result: EmailAnalysis; onReset: () => void }) {
  const links = [...result.links].sort((left, right) => Number(right.prediction === 'phishing') - Number(left.prediction === 'phishing'))
  return <div className="email-result">
    <p className="email-triage-summary">{result.triage_summary}</p>
    <div className="email-counts" aria-label="Link screening totals"><span>{result.extracted_link_count} supported links</span><span>{result.phishing_link_count} phishing predictions</span><span>{result.legitimate_link_count} legitimate predictions</span></div>
    <section className="email-classifier-result" aria-label="Separate email text classifier">
      <h3>Separate email-text classifier</h3>
      {result.email_classification.status === 'available' && result.email_classification.prediction ? <>
        <p><strong>{result.email_classification.prediction === 'phishing' ? 'Phishing text prediction' : 'Legitimate text prediction'}</strong> · {result.email_classification.model_version} · score {((result.email_classification.phishing_score ?? 0) * 100).toFixed(1)}%</p>
        <p>Uncalibrated model score, not message authentication or a safety verdict.</p>
      </> : <p>Email model unavailable ({result.email_classification.reason || 'not configured'}). No email-text result is available.</p>}
    </section>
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
