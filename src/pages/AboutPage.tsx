const GITHUB_URL = 'https://github.com/sudeepr45/PhishGuard-AI'

export function AboutPage() {
  return <section className="about-page" aria-labelledby="about-title">
    <header className="page-hero">
      <div className="eyebrow"><span className="eyebrow-line" /> PROJECT GUIDE</div>
      <p className="kicker">ABOUT PHISHGUARD AI</p>
      <h1 id="about-title">A URL classifier, with its limits in view.</h1>
      <p className="page-lede">PhishGuard AI is a research prototype for URL-based phishing classification. It shows the selected model’s prediction, its mathematical evidence, and a separate experimental novelty signal.</p>
    </header>

    <div className="about-grid">
      <article id="what-it-is"><span className="section-index">OVERVIEW</span><h2>What the system does today</h2><p>It accepts an HTTP(S) URL string, derives 17 URL structure measurements, and classifies it using the frozen url-classifier-3 Logistic Regression model. The app also reports an independent Isolation Forest novelty result when that artifact is available.</p></article>
      <article id="dataset"><span className="section-index">DATASET</span><h2>UCI PhiUSIIL</h2><p>The model was trained using URL values and labels from the UCI PhiUSIIL Phishing URL (Website) Dataset. The training pipeline ignores the dataset’s precomputed page features and derives the model inputs from the URL string.</p></article>
      <article id="classifier"><span className="section-index">URL CLASSIFICATION</span><h2>Logistic Regression</h2><p>Version url-classifier-3 uses StandardScaler with class-balanced Logistic Regression. Per-feature contributions are mathematical terms in the model’s phishing logit, not causal explanations. The returned class scores are uncalibrated.</p></article>
      <article id="novelty"><span className="section-index">EXPERIMENTAL SIGNAL</span><h2>Isolation Forest</h2><p>Version url-novelty-1 measures how structurally unusual a URL looks relative to legitimate training examples. It does not change the classifier’s prediction. Unusual does not mean malicious, and familiar does not prove legitimate.</p></article>
      <article id="email"><span className="section-index">SEPARATE EMAIL MODEL</span><h2>Email text and links stay distinct</h2><p>The service parses selected headers, screens links with the URL model, and runs a separate TF-IDF email-text classifier when its local artifact is available. Email content is transient and is not saved. The classifier has a 35% legitimate false-positive rate on its independent validation corpus, so its output is a limited research signal.</p></article>
      <article id="evaluation"><span className="section-index">INDEPENDENT EVALUATION</span><h2>Results call for caution</h2><p>On the retained Mendeley external set, the classifier’s phishing recall was 0.9968 but its legitimate false-positive rate was 0.8619. The novelty detector’s ROC-AUC was 0.4413. Source lineage cannot be established for every record; these results do not establish broad generalization.</p></article>
      <article id="limitations"><span className="section-index">LIMITATIONS</span><h2>What it does not verify</h2><p>The system does not open a URL for threat reputation checks; Safe Browsing is a separate opt-in lookup and sends the URL to Google. DNS policy records do not establish that a particular email passed SPF, DKIM, or DMARC. Pasted Authentication-Results headers remain unverified user text.</p></article>
      <article><span className="section-index">LIMITED STATIC INSPECTION</span><h2>Page signals are not a safety verdict</h2><p>The separate website inspection mode fetches bounded HTTP(S) HTML without running JavaScript or submitting forms. It reports visible form and link indicators but misses client-rendered and later-loaded content. A reputation no-match and an unavailable check are not proof of safety.</p></article>
      <article><span className="section-index">INTERPRETING THE OUTPUT</span><h2>Signals are not verdicts about intent</h2><p>Measured features describe URL characteristics; model contributions show how those values add to the Logistic Regression decision function. Neither the measurements nor individual contributions prove that a URL is malicious.</p></article>
      <article className="github-card"><div><span className="section-index">SOURCE CODE</span><h2>Project repository</h2><p>Review the implementation and research documentation.</p></div><a href={GITHUB_URL} target="_blank" rel="noreferrer">Open GitHub <span aria-hidden="true">↗</span></a></article>
    </div>
  </section>
}
