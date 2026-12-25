import {
  FEATURE_NAMES,
  type MeasuredFeatures,
  type UrlAnalysis,
} from '../services/urlAnalysis'

export const measuredFeatures = Object.fromEntries(
  FEATURE_NAMES.map((name) => [name, 0]),
) as MeasuredFeatures

export const analysisPayload = {
  normalized_url: 'https://example.com/',
  prediction: 'legitimate',
  model_version: 'url-classifier-3',
  model_algorithm: 'logistic_regression',
  model_scope: 'URL text only; the destination was not fetched.',
  phishing_score: 0.1,
  legitimate_score: 0.9,
  decision_threshold: 0.5,
  measured_features: measuredFeatures,
  evidence: measuredFeatures,
  explanation: null,
  novelty_detection: {
    available: false,
    is_unusual: null,
    anomaly_score: null,
    threshold: null,
    detector_version: null,
    detector: null,
    interpretation: 'Novelty detection is unavailable.',
  },
  interpretation: 'This is a URL model prediction.',
} satisfies UrlAnalysis

export const historyPagePayload = {
  items: [],
  total: 0,
  limit: 20,
  offset: 0,
  has_more: false,
}
