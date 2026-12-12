import { lazy, Suspense, useEffect, useRef } from 'react'
import { ChevronLeft, ChevronRight, X } from 'lucide-react'
import { formatDateTime } from '../utils'

const LogDetail = lazy(() => import('./LogDetail'))

export default function LogEventDialog({ rows, selectedId, detail, onSelect, onRetry, hiddenColumns }) {
  const ref = useRef(null)
  const index = rows.findIndex(row => row.id === selectedId)
  const previous = index > 0 ? rows[index - 1] : null
  const next = index >= 0 ? rows[index + 1] : null
  const log = detail?.id === selectedId ? detail : null
  const summary = log?.data || rows[index]
  const close = () => onSelect(null)
  useEffect(() => {
    const dialog = ref.current
    if (dialog.showModal) dialog.showModal()
    else dialog.open = true
    return () => dialog.close?.()
  }, [])
  const loading = <p className="p-5" role="status">Loading event…</p>
  return <dialog ref={ref} className="log-dialog" aria-label="Event details"
    onCancel={close} onClick={e => { if (e.target === ref.current) close() }}
    onKeyDown={e => {
      if (e.key === 'ArrowLeft' && previous) onSelect(previous.id)
      if (e.key === 'ArrowRight' && next) onSelect(next.id)
    }}>
    <header>
      <div className="mr-auto">
        <h2>Event details</h2>
        <p>{[formatDateTime(summary?.timestamp), summary?.log_type, summary?.rule_action, summary?.protocol].filter(Boolean).join(' · ')}</p>
      </div>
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
        <p role="alert">Could not load this event.</p>
        <button type="button" className="log-tool" onClick={onRetry}>Retry</button>
      </div> : log?.data ? <Suspense fallback={loading}>
        <LogDetail log={log.data} hiddenColumns={hiddenColumns} />
      </Suspense> : loading}
    </div>
  </dialog>
}
