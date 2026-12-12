import { lazy, Suspense, useLayoutEffect, useRef } from 'react'
import { ChevronLeft, ChevronRight, Columns2, X } from 'lucide-react'
import { MAX_PINS, PinButton, sameEvent } from './EventPins'
import { formatDateTime } from '../utils'

const LogDetail = lazy(() => import('./LogDetail'))
const EventComparison = lazy(() => import('./EventComparison'))

// Establish the modal and keyboard boundary immediately, including while
// waiting on the optional comparison or event detail code to download.
function LogDialog({ label, className = '', onClose, onKeyDown, children }) {
  const ref = useRef(null)
  useLayoutEffect(() => {
    const dialog = ref.current
    if (dialog.showModal) dialog.showModal()
    else dialog.open = true
    return () => dialog.close?.()
  }, [])
  return <dialog ref={ref} className={'log-dialog ' + className} aria-label={label}
    onCancel={onClose} onClick={e => { if (e.target === ref.current) onClose() }}
    onKeyDown={onKeyDown}>{children}</dialog>
}

export function ComparisonDialog({ pins, onClose, onRemove }) {
  return <LogDialog label="Compare events" className="event-compare" onClose={onClose}>
    <div className="event-compare-body">
      <header>
        <Columns2 size={19} aria-hidden="true" />
        <div className="mr-auto">
          <h2>Compare events</h2>
          <p>Changes are highlighted against the first available event.</p>
        </div>
        <button type="button" className="log-tool" aria-label="Close comparison" onClick={onClose}>
          <X size={17} aria-hidden="true" />
        </button>
      </header>
      <Suspense fallback={<p className="p-5" role="status">Loading comparison…</p>}>
        <EventComparison pins={pins} onRemove={onRemove} />
      </Suspense>
    </div>
  </LogDialog>
}

export default function LogEventDialog({ rows, selectedId, detail, onSelect, onRetry, hiddenColumns, pins = [], onPin }) {
  const index = rows.findIndex(row => row.id === selectedId)
  const previous = index > 0 ? rows[index - 1] : null
  const next = index >= 0 ? rows[index + 1] : null
  const log = detail?.id === selectedId ? detail : null
  const summary = log?.data || rows[index]
  const close = () => onSelect(null)
  const loading = <p className="p-5" role="status">Loading event…</p>
  return <LogDialog label="Event details" onClose={close}
    onKeyDown={e => {
      if (e.key === 'ArrowLeft' && previous) onSelect(previous.id)
      if (e.key === 'ArrowRight' && next) onSelect(next.id)
    }}>
    <header>
      <div className="mr-auto">
        <h2>Event details</h2>
        <p>{[formatDateTime(summary?.timestamp), summary?.log_type, summary?.rule_action, summary?.protocol].filter(Boolean).join(' · ')}</p>
      </div>
      {onPin && summary && !log?.removed && <PinButton event={summary} pinned={pins.some(pin => sameEvent(pin, summary))}
        full={pins.length >= MAX_PINS} onToggle={onPin} />}
      <button type="button" className="log-tool" disabled={!previous} aria-label="Previous event" onClick={() => onSelect(previous.id)}>
        <ChevronLeft size={17} aria-hidden="true" />
      </button>
      <button type="button" className="log-tool" disabled={!next} aria-label="Next event" onClick={() => onSelect(next.id)}>
        <ChevronRight size={17} aria-hidden="true" />
      </button>
      <button type="button" className="log-tool" aria-label="Close event details" onClick={close}><X size={17} aria-hidden="true" /></button>
    </header>
    <div key={selectedId} className="log-dialog-content">
      {log?.error ? <div className="p-5 flex items-center gap-3">
        <p role="alert">{log.removed ? 'This event is no longer available. It may have expired.' : 'Could not load this event.'}</p>
        <button type="button" className="log-tool" onClick={onRetry}>Retry</button>
      </div> : log?.data ? <Suspense fallback={loading}>
        <LogDetail log={log.data} hiddenColumns={hiddenColumns} />
      </Suspense> : loading}
    </div>
  </LogDialog>
}
