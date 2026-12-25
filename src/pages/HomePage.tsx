import { AnalysisInput, type InputMode } from '../components/home/AnalysisInput'
import { PUBLIC_DEMO_MODE } from '../runtimeConfig'
import type { WebsiteInspectionCapability } from '../services/serviceCapabilities'

type HomePageProps = {
  onAnalyze: (mode: InputMode, value?: string) => Promise<void>
  navigate: (path: string) => void
  websiteInspectionCapability: WebsiteInspectionCapability | 'checking'
}

export function HomePage({ onAnalyze, navigate, websiteInspectionCapability }: HomePageProps) {
  return <div className="home-page">
    <section className="home-hero" aria-labelledby="home-title">
      <div className="hero-copy">
        <div className="eyebrow"><span className="eyebrow-line" /> PHISHGUARD AI · URL CLASSIFICATION</div>
        <p className="kicker">A clearer look at suspicious links</p>
        <h1 id="home-title">Check a link before you trust it.</h1>
        <p className="hero-description">Understand what a URL classifier detects and see the evidence behind its prediction.</p>
      </div>
      <AnalysisInput onSubmit={onAnalyze} />
    </section>

    <section className="home-info" aria-label="How analysis works">
      <article><span className="info-symbol">01</span><h2>URL text only</h2><p>The submitted address is analyzed without opening the destination.</p></article>
      <article><span className="info-symbol">02</span><h2>{PUBLIC_DEMO_MODE ? 'Browser-local history' : 'Local history'}</h2><p>{PUBLIC_DEMO_MODE ? 'URL result records stay in this browser and are never sent to the API history service.' : 'Completed URL analyses are saved to this installation’s local history.'}</p></article>
      <article><span className="info-symbol">03</span><h2>Research prototype</h2><p>A model result is one signal, not a guarantee that a site is safe or malicious.</p></article>
    </section>

    <div className="home-sections">
      <section className="home-section-card" aria-labelledby="start-title">
        <span className="section-index">CHOOSE AN EXPERIENCE</span>
        <h2 id="start-title">What would you like to check?</h2>
        <p>URL analysis returns URL model signals. Email screening adds a separate research text-model signal and screens extracted links with the URL model.</p>
        <div className="navigation-cards">
          <button className="navigation-card" type="button" onClick={() => navigate('/analyze')}><strong>Analyze a URL</strong><span>Submit one HTTP(S) address and review the model’s prediction and evidence.</span><b>Open URL analysis →</b></button>
          <button className="navigation-card" type="button" onClick={() => navigate('/email')}><strong>Inspect an email</strong><span>Paste message text for a separate text-model signal and supported link screening.</span><b>Open email screening →</b></button>
        </div>
      </section>

      <section className="home-section-card" id="how-it-works" aria-labelledby="how-title">
        <span className="section-index">HOW IT WORKS</span>
        <h2 id="how-title">Two signals, separate meanings.</h2>
        <p>Each URL request goes through the selected classifier and the separate experimental novelty detector.</p>
        <div className="signal-cards">
          <article className="signal-card"><span className="signal-tag">CLASSIFICATION</span><h3>Does the model predict phishing?</h3><p>Logistic Regression classifies the URL string as phishing or legitimate and returns uncalibrated class scores.</p></article>
          <article className="signal-card"><span className="signal-tag novelty-tag">NOVELTY · EXPERIMENTAL</span><h3>Does its structure look unusual?</h3><p>Isolation Forest reports structural unusualness separately. An unusual URL is not automatically phishing.</p></article>
        </div>
      </section>

      <section className="home-section-card" aria-labelledby="results-title">
        <span className="section-index">UNDERSTANDING RESULTS</span>
        <h2 id="results-title">Evidence needs context.</h2>
        <ul className="plain-list">
          <li>Feature measurements describe parts of the URL, such as its hostname, path, and query string.</li>
          <li>Logistic Regression contributions show the mathematical terms that add up to its decision value. They are not causal explanations.</li>
          <li>A legitimate prediction is not proof of safety, and no individual feature proves malicious intent.</li>
        </ul>
      </section>

      <section className="home-section-card" id="limitations" aria-labelledby="limits-title">
        <span className="section-index">LIMITATIONS & AWARENESS</span>
        <h2 id="limits-title">Use the result as a prompt to look closer.</h2>
        <p>PhishGuard AI provides URL and email-text screening, optional Safe Browsing reputation lookup, and domain SPF/DKIM/DMARC DNS inspection. These checks do not prove a message passed authentication or that a destination is safe. Independent email validation found substantial false positives, so predictions should not be used as the only security control.</p>
        <p className="feature-capability-status" role="status">{websiteInspectionCapability === 'available'
          ? 'This API currently supports bounded static website inspection. It does not execute scripts or establish that a site is safe.'
          : websiteInspectionCapability === 'unknown' || websiteInspectionCapability === 'checking'
            ? 'Website inspection is hidden until the API confirms the capability is available.'
            : 'Website inspection is disabled on the public Render API until destination-level egress protections and abuse controls are available.'}</p>
        <div className="awareness-note">When a message pressures you to act, open the service through a known bookmark or type its address yourself instead of following an unexpected link.</div>
      </section>
    </div>
  </div>
}
