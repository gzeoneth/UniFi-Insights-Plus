import { Activity, Archive, Gauge, ListTree } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import CollectionHealth from './CollectionHealth'
import RequestPerformance from './RequestPerformance'
import RuleUsage from './RuleUsage'
import RetentionPolicy from './RetentionPolicy'
import { ProfileGate } from './ExclusionProfiles'
import './operations.css'

const panels = [
  ['health', 'Health', Activity],
  ['performance', 'Performance', Gauge],
  ['rules', 'Rule usage', ListTree],
  ['retention', 'Retention', Archive],
]

function requestedPanel(request) {
  return panels.some(([id]) => id === request?.panel) ? request.panel : 'health'
}

export default function Operations({ healthRequest, sectionRequest, databasePoll }) {
  const [panel, setPanel] = useState(() => requestedPanel(sectionRequest))
  const [visitedRetention, setVisitedRetention] = useState(panel === 'retention')
  const scroll = useRef(null)
  const showPanel = id => {
    setPanel(id)
    if (id === 'retention') setVisitedRetention(true)
    scroll.current.scrollTop = 0
  }
  useEffect(() => { showPanel('health') }, [healthRequest])
  useEffect(() => { showPanel(requestedPanel(sectionRequest)) }, [sectionRequest])

  return <div className="h-full overflow-auto" ref={scroll}>
    <div className="operations-page">
      <div className="ops-heading">
        <h1>Operations</h1>
        <nav className="segment-control" aria-label="Operations">
          {panels.map(([id, label, Icon]) => <button type="button" key={id} aria-pressed={panel === id}
            onClick={() => showPanel(id)}>
            <Icon size={15} aria-hidden="true" />{label}
          </button>)}
        </nav>
      </div>
      {panel === 'health' && <CollectionHealth databasePoll={databasePoll}
        onPerformance={() => showPanel('performance')} />}
      {panel === 'performance' && <RequestPerformance />}
      {panel === 'rules' && <ProfileGate activeTab="rules"><RuleUsage /></ProfileGate>}
      {/* Preserve unsaved policy fields when inspecting another panel. */}
      {visitedRetention && <div hidden={panel !== 'retention'}><RetentionPolicy /></div>}
    </div>
  </div>
}
