import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { AnalysisResultView } from './AnalysisResultView'
import { analysisPayload } from '../../test/fixtures'
import { FEATURE_NAMES, type UrlAnalysis } from '../../services/urlAnalysis'

const detailedPayload = {
  ...analysisPayload,
  explanation: {
    model_version: 'url-classifier-3',
    model_algorithm: 'logistic_regression',
    positive_class: 'phishing',
    intercept: 0,
    reconstructed_logit: 0,
    decision_function_logit: 0,
    reconstruction_error: 0,
    feature_contributions: FEATURE_NAMES.map((feature_name) => ({
      feature_name,
      measured_value: 0,
      standardized_value: 0,
      coefficient: 0,
      logit_contribution: 0,
      direction: 'neutral' as const,
    })),
    interpretation: 'Additive Logistic Regression contributions.',
  },
} satisfies UrlAnalysis

describe('AnalysisResultView', () => {
  it('keeps model scores and mathematical explanations in the collapsed technical details', async () => {
    const user = userEvent.setup()
    render(<AnalysisResultView result={detailedPayload} />)

    expect(screen.getByRole('heading', { name: 'No phishing pattern detected' })).toBeTruthy()
    expect(screen.getByText(/86\.2% of legitimate URLs/)).toBeTruthy()
    expect(screen.getByText('Unable to assess')).toBeTruthy()

    const summary = screen.getByText('Technical Details: Model, Features and Full Explanation')
    const disclosure = summary.closest('details')
    expect(disclosure?.open).toBe(false)
    expect(disclosure?.querySelector('#scores-title')).not.toBeNull()
    expect(disclosure?.querySelector('#scores-title')?.closest('section')).not.toBeNull()
    expect(disclosure?.open).toBe(false)

    await user.click(summary)

    expect(screen.getByRole('heading', { name: 'Classifier scores' })).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'All feature contributions' })).toBeTruthy()
    expect(screen.getByText('UNCALIBRATED')).toBeTruthy()
    expect(screen.getByText('10.0%')).toBeTruthy()
    expect(screen.getByText('90.0%')).toBeTruthy()
  })

  it('keeps novelty separate from the phishing verdict', () => {
    render(<AnalysisResultView result={analysisPayload} />)

    expect(screen.getAllByRole('heading', { name: 'Novelty detection' })).toHaveLength(2)
    expect(screen.getAllByText('Unable to assess')).toHaveLength(2)
    expect(screen.getAllByText(/Novelty is separate from the phishing prediction/).length).toBeGreaterThan(0)
  })

  it.each([
    [false, 'Familiar URL patterns'],
    [true, 'Unusual URL pattern'],
  ])('presents novelty outcome %s independently', (isUnusual, label) => {
    render(<AnalysisResultView result={{
      ...analysisPayload,
      novelty_detection: {
        available: true,
        is_unusual: isUnusual,
        anomaly_score: 0.4,
        threshold: 0.6,
        detector_version: 'url-novelty-1',
        detector: 'IsolationForest',
        interpretation: 'Novelty describes structural difference, not phishing intent.',
      },
    }} />)

    expect(screen.getByText(label)).toBeTruthy()
    expect(screen.getAllByText(/Novelty is separate from the phishing prediction/).length).toBeGreaterThan(0)
  })
})
