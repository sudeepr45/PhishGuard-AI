import type { WebsiteInspectionCapability } from '../../services/serviceCapabilities'

export type AnalysisSource = 'url' | 'email' | 'website'

const sources: { id: AnalysisSource; label: string }[] = [
  { id: 'url', label: 'URL' },
  { id: 'email', label: 'EMAIL' },
]

type AnalysisSourceSelectorProps = {
  selected: AnalysisSource
  onSelect: (source: AnalysisSource) => void
  websiteInspectionCapability: WebsiteInspectionCapability | 'checking'
}

export function AnalysisSourceSelector({ selected, onSelect, websiteInspectionCapability }: AnalysisSourceSelectorProps) {
  const visibleSources = websiteInspectionCapability === 'available'
    ? [...sources, { id: 'website' as const, label: 'LIVE PAGE' }]
    : sources
  return (
    <>
      <div className="analysis-source-selector" role="group" aria-label="Analysis source">
        {visibleSources.map(({ id, label }) => (
          <button key={id} type="button" aria-pressed={selected === id}
            className={selected === id ? 'source-option is-selected' : 'source-option'}
            onClick={() => onSelect(id)}>
            <span className="source-option-indicator" aria-hidden="true" />{label}
          </button>
        ))}
      </div>
      {websiteInspectionCapability !== 'available' && <p className="feature-capability-status" role="status">
        {websiteInspectionCapability === 'unknown'
          ? 'Live page inspection is hidden because this API did not confirm that the capability is available.'
          : websiteInspectionCapability === 'checking'
            ? 'Checking whether live page inspection is available from this API.'
            : 'Live page inspection is disabled on the public API until destination-level egress protections and abuse controls are available.'}
      </p>}
    </>
  )
}
