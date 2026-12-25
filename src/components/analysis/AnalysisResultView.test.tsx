import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { AnalysisResultView } from './AnalysisResultView'
import { analysisPayload } from '../../test/fixtures'

describe('AnalysisResultView', () => {
  it('renders the prediction, model scores, and separate novelty status', () => {
    render(<AnalysisResultView result={analysisPayload} />)

    expect(screen.getByRole('heading', { name: 'No phishing pattern detected' })).toBeTruthy()
    expect(screen.getByText('UNCALIBRATED')).toBeTruthy()
    expect(screen.getByText('10.0%')).toBeTruthy()
    expect(screen.getByText('90.0%')).toBeTruthy()
    expect(screen.getByText('Unavailable')).toBeTruthy()
    expect(screen.getByText('https://example.com/')).toBeTruthy()
    expect(screen.getByText(/86\.2% of legitimate URLs/)).toBeTruthy()
  })
})
