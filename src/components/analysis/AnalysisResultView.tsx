import {
  FEATURE_DESCRIPTIONS,
  FEATURE_NAMES,
  FEATURE_NOTES,
  type AnalysisResult,
  type AnalysisHistoryRecord,
  type FeatureName,
} from '../../services/urlAnalysis'
import { CopyUrlActions } from './CopyUrlActions'

type ResultFields = Pick<AnalysisResult,
  'normalized_url' | 'prediction' | 'model_version' | 'model_algorithm' |
  'phishing_score' | 'legitimate_score' | 'decision_threshold' | 'measured_features' | 'explanation'> &
  Partial<Pick<AnalysisResult, 'novelty_detection' | 'model_scope' | 'interpretation'>>

type Props = { result: ResultFields | AnalysisHistoryRecord; archived?: boolean; createdAt?: string }

function formatScore(score: number) { return `${(score * 100).toFixed(1)}%` }
function formatLogit(value: number) { return `${value >= 0 ? '+' : ''}${value.toFixed(4)}` }
function displayFeature(name: FeatureName, value: number) {
  if (['uses_https', 'is_ip_hostname', 'authority_has_at_sign', 'path_has_dot_segment', 'has_fragment'].includes(name)) return value ? 'Yes' : 'No'
  return value.toLocaleString()
}
function formatAlgorithm(value: string) {
  if (value === 'random_forest') return 'Random Forest'
  if (value === 'logistic_regression') return 'Logistic Regression'
  return value.replaceAll('_', ' ')
}

export function AnalysisResultView({ result, archived = false, createdAt }: Props) {
  const scope = 'model_scope' in result ? result.model_scope : undefined
  const interpretation = 'interpretation' in result ? result.interpretation : undefined
  const novelty = 'novelty_detection' in result ? result.novelty_detection : undefined
  const leadingContributions = result.explanation?.feature_contributions
    .toSorted((left, right) => Math.abs(right.logit_contribution) - Math.abs(left.logit_contribution))
    .slice(0, 3) ?? []
  const phishing = result.prediction === 'phishing'

  return <article className={`result-post${archived ? ' result-content-archived' : ''}`}>
    {archived && <p className="archive-label">SAVED RESULT · NOT REANALYZED</p>}
    <div className={`result-verdict result-verdict-${result.prediction}`}>
      <span className="verdict-badge">{phishing ? 'PHISHING PREDICTION' : 'LEGITIMATE PREDICTION'}</span>
      <h2>{phishing ? 'Looks like phishing' : 'No phishing pattern detected'}</h2>
      <p>{phishing
        ? 'The URL classifier returned a phishing prediction for this address. Verify the sender and destination independently before taking action.'
        : 'The URL classifier did not identify a phishing pattern in this address. This is not proof that the link or site is safe.'}</p>
      <p className="result-research-warning">Research screening only. On the recorded external dataset, 86.2% of legitimate URLs were flagged as phishing. Predictions can be wrong; verify independently.</p>
    </div>

    <section className="result-url-block" aria-label="Analyzed URL">
      <span className="section-index">ANALYZED URL</span>
      <code className="result-url">{result.normalized_url}</code>
      <CopyUrlActions url={result.normalized_url} />
      {createdAt && <p className="result-created-at">Saved {new Date(createdAt).toLocaleString()}</p>}
    </section>

    {leadingContributions.length > 0 && <section className="result-factors" aria-labelledby="factors-title">
      <h3 id="factors-title">Important factors in this prediction</h3>
      <p>These are the largest mathematical contributions to the model’s decision value. They describe how this classifier responded, not proof of intent.</p>
      <ul>{leadingContributions.map((item) => <li key={item.feature_name}>
        <span>{FEATURE_DESCRIPTIONS[item.feature_name]}</span>
        <strong className={item.logit_contribution > 0 ? 'contribution-positive' : item.logit_contribution < 0 ? 'contribution-negative' : ''}>
          {formatLogit(item.logit_contribution)} <small>{item.direction.replaceAll('_', ' ')}</small>
        </strong>
      </li>)}</ul>
    </section>}

    <section className={`novelty-summary${novelty?.available && novelty.is_unusual ? ' novelty-is-unusual' : ''}`} aria-labelledby="novelty-title">
      <div><span className="section-index">SEPARATE EXPERIMENTAL SIGNAL</span><h3 id="novelty-title">Novelty detection</h3></div>
      {!novelty || !novelty.available
        ? <p className="novelty-verdict">Unavailable</p>
        : <p className="novelty-verdict">{novelty.is_unusual ? 'Unusual URL structure' : 'Within familiar training patterns'}</p>}
      <p className="novelty-note">{novelty?.interpretation ?? 'No novelty result was saved with this historical analysis.'} Novelty is separate from the phishing prediction; unusual does not mean malicious.</p>
    </section>

    <section className="result-scores" aria-labelledby="scores-title">
      <div className="section-heading-compact"><h3 id="scores-title">Model scores</h3><span>UNCALIBRATED</span></div>
      <p><span>Phishing</span><strong>{formatScore(result.phishing_score)}</strong><span className="score-separator">·</span><span>Legitimate</span><strong>{formatScore(result.legitimate_score)}</strong></p>
      <small>These are model outputs, not calibrated real-world probabilities.</small>
    </section>

    <details className="technical-details">
      <summary>Technical details <span>Model, features and full explanation</span></summary>
      <div className="technical-body">
        {result.explanation && <section className="technical-section">
          <h3>All feature contributions</h3>
          <p>Contributions are additive mathematical terms in the Logistic Regression phishing logit. They are not causal explanations.</p>
          <dl className="contribution-list">
            {[...result.explanation.feature_contributions].sort((left, right) => Math.abs(right.logit_contribution) - Math.abs(left.logit_contribution)).map((item) => (
              <div key={item.feature_name} className="contribution-item">
                <dt><strong>{FEATURE_DESCRIPTIONS[item.feature_name]}</strong><code>{item.feature_name}</code><small>Measured {item.measured_value.toLocaleString()} · standardized {item.standardized_value.toFixed(4)} × coefficient {item.coefficient.toFixed(4)}</small></dt>
                <dd className={item.logit_contribution > 0 ? 'contribution-positive' : item.logit_contribution < 0 ? 'contribution-negative' : ''}>{formatLogit(item.logit_contribution)}<small>{item.direction.replaceAll('_', ' ')}</small></dd>
              </div>
            ))}
          </dl>
          <div className="logit-summary"><span>Intercept <strong>{formatLogit(result.explanation.intercept)}</strong></span><span>Reconstructed logit <strong>{formatLogit(result.explanation.reconstructed_logit)}</strong></span><span>Decision function <strong>{formatLogit(result.explanation.decision_function_logit)}</strong></span></div>
          <p className="technical-footnote">Absolute reconstruction difference {result.explanation.reconstruction_error.toExponential(2)} · {result.explanation.model_version}</p>
        </section>}

        <section className="technical-section">
          <h3>Measured URL features</h3>
          <p>Measurements describe URL characteristics. They do not prove malicious intent.</p>
          <dl className="feature-list">{FEATURE_NAMES.map((name) => <div key={name}><dt>{FEATURE_DESCRIPTIONS[name]}<small>{FEATURE_NOTES[name]}</small></dt><dd>{displayFeature(name, result.measured_features[name])}</dd></div>)}</dl>
        </section>

        <section className="technical-section">
          <h3>Novelty details</h3>
          {!novelty?.available ? <p>{novelty?.interpretation ?? 'No novelty result was saved with this historical analysis.'}</p> : <>
            <p>{novelty.interpretation}</p>
            <dl className="technical-metadata"><div><dt>Anomaly score</dt><dd>{novelty.anomaly_score!.toFixed(6)}</dd></div><div><dt>Threshold</dt><dd>{novelty.threshold!.toFixed(6)}</dd></div><div><dt>Detector</dt><dd>{novelty.detector_version} · {novelty.detector}</dd></div></dl>
          </>}
        </section>

        <section className="technical-section">
          <h3>Model information and limits</h3>
          <dl className="technical-metadata"><div><dt>Version</dt><dd>{result.model_version}</dd></div><div><dt>Algorithm</dt><dd>{formatAlgorithm(result.model_algorithm)}</dd></div><div><dt>Decision threshold</dt><dd>{formatScore(result.decision_threshold)}</dd></div></dl>
          {scope && <p>{scope}</p>}
          {interpretation && <p>{interpretation}</p>}
          <p>Scores are uncalibrated. The destination was not fetched; there is no live reputation or page-content inspection. No result guarantees safety.</p>
        </section>
      </div>
    </details>
  </article>
}
