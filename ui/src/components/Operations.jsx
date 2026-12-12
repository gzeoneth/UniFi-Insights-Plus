import { Activity, Archive, ListTree } from 'lucide-react'
import { useEffect, useState } from 'react'
import CollectionHealth from './CollectionHealth'
import RuleUsage from './RuleUsage'
import RetentionPolicy from './RetentionPolicy'
import { ProfileGate } from './ExclusionProfiles'

const panels = [
  ['health', 'Health', Activity],
  ['rules', 'Rule usage', ListTree],
  ['retention', 'Retention', Archive],
]

export default function Operations({ healthRequest, databasePoll }) {
  const [panel, setPanel] = useState('health')
  const [visitedRetention, setVisitedRetention] = useState(false)
  useEffect(() => { setPanel('health') }, [healthRequest])

  return <div className="h-full overflow-auto">
    <div className="operations-page">
      <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
        <h1>Operations</h1>
        <nav className="segment-control" aria-label="Operations">
          {panels.map(([id, label, Icon]) => <button key={id} aria-pressed={panel === id}
            onClick={() => {
              setPanel(id)
              if (id === 'retention') setVisitedRetention(true)
            }}>
            <Icon size={15} />{label}
          </button>)}
        </nav>
      </div>
      {panel === 'health' && <CollectionHealth databasePoll={databasePoll} />}
      {panel === 'rules' && <ProfileGate activeTab="rules"><RuleUsage /></ProfileGate>}
      {/* Preserve unsaved policy fields when inspecting another panel. */}
      {visitedRetention && <div hidden={panel !== 'retention'}><RetentionPolicy /></div>}
    </div>
  </div>
}
