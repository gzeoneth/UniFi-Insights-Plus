import { useRef, useState, useSyncExternalStore } from 'react'
import { ArrowDownWideNarrow, Clock3, Gauge, Trash2 } from 'lucide-react'
import {
  TIMING_LIMIT, clearRequestTimings, getRequestTimings, getTimingSummary, subscribeRequestTimings,
} from '../lib/requestTimings'

const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' })
const totals = [
  ['headers', 'Server to headers'],
  ['handler', 'Request handler'],
  ['db_hold', 'Connection held'],
]
const phases = [
  ['query', 'SQL and fetch'],
  ['pool_wait', 'Connection wait'],
  ['db_setup', 'Database setup'],
  ['commit', 'Commit'],
  ['auth', 'Authentication'],
  ['admission', 'Request queue'],
  ['audit', 'Audit'],
  ['analytics_setup', 'Analytics setup'],
  ['stats_validation', 'Interval check'],
]
const dashboard = [
  ['stats_overview', 'Overview'],
  ['stats_charts', 'Charts'],
  ['stats_dimensions', 'Services, DNS and countries'],
  ['stats_addresses', 'Address rankings'],
  ['stats_threats', 'Threat rankings'],
]

function duration(ms) {
  if (ms == null) return '—'
  if (ms >= 1000) return (ms / 1000).toFixed(2) + ' s'
  if (ms > 0 && ms < 0.1) return '<0.1 ms'
  return (ms < 10 ? ms.toFixed(1) : Math.round(ms)) + ' ms'
}

function Bar({ value, maximum }) {
  return <span className="ops-track" aria-hidden="true">
    <span style={{ width: (maximum > 0 ? value / maximum * 100 : 0) + '%' }} />
  </span>
}

function Breakdown({ entry }) {
  const { category, elapsed, recordedAt, stages, status } = entry
  const reportedTotals = totals.filter(([key]) => stages[key] != null)
  const measured = phases.filter(([key]) => stages[key] != null)
  const groups = dashboard.filter(([key]) => stages[key] != null)
  const scale = Math.max(elapsed, ...Object.values(stages))
  const longest = measured.filter(([key]) => stages[key] > 0)
    .sort(([a], [b]) => stages[b] - stages[a])[0]
  const hint = {
    query: ['Event details', 'Event batch'].includes(category)
      ? 'This includes the database query and reading its results.'
      : 'Try a shorter time range and compare the SQL time across requests.',
    pool_wait: 'Compare connection waits with and without other queries running.',
    admission: 'This request waited for a server slot before it could run.',
    auth: 'This includes checking access before handling the request.',
  }[longest?.[0]]
  const rows = items => <dl className="ops-breakdown">
    {items.map(([key, label]) => <div key={key}>
      <dt>{label}</dt>
      <dd><Bar value={stages[key]} maximum={scale} />{duration(stages[key])}</dd>
    </div>)}
  </dl>

  return <>
    <div className="ops-split">
      <div>
        <h3>{category}</h3>
        <p className="ops-note">{clock.format(recordedAt)} · HTTP {status}</p>
      </div>
      <strong>{duration(elapsed)}</strong>
    </div>
    {reportedTotals.length || measured.length || groups.length ? <>
      {hint && <p className="ops-insight">
        <span>Longest reported step · {longest[1]}</span> {hint}
      </p>}
      {reportedTotals.length > 0 && rows(reportedTotals)}
      {measured.length > 0 && <><h4>Server steps</h4>{rows(measured)}</>}
      {groups.length > 0 && <><h4 className="ops-dashboard-stages">Dashboard stages</h4>{rows(groups)}</>}
      <p className="ops-note">
        {stages.db_hold != null && 'Connection time includes work done while holding a database connection. '}
        Stages can overlap. Compare the bars separately. Missing stages were not reported.
      </p>
    </> : <p className="ops-note">No server timings for this request. Only the browser time is available.</p>}
  </>
}

export default function RequestPerformance() {
  const samples = useSyncExternalStore(subscribeRequestTimings, getRequestTimings)
  const [filter, setFilter] = useState('')
  const [slowestFirst, setSlowestFirst] = useState(false)
  const [selection, setSelection] = useState(null)
  const detail = useRef(null)
  const categories = [...new Set(samples.map(item => item.category))].sort()
  const active = categories.includes(filter) ? filter : ''
  const visible = samples.filter(item => !active || item.category === active)
  if (slowestFirst) visible.sort((a, b) => b.elapsed - a.elapsed)
  const selected = visible.find(item => item.id === selection) ?? visible[0]
  const summary = getTimingSummary(visible)

  return <section className="ops-screen" aria-label="Request performance">
    <div className="ops-panel-title">
      <div>
        <h2>Request performance</h2>
        <p className="ops-note">Time from request to response headers in this tab. Downloads and rendering are excluded.</p>
      </div>
      <button type="button" className="console-button" disabled={!samples.length} onClick={() => {
        setFilter('')
        setSelection(null)
        clearRequestTimings()
      }}><Trash2 size={15} aria-hidden="true" />Clear history</button>
    </div>

    {!samples.length ? <div className="ops-panel ops-empty" role="status">
      <Gauge size={32} aria-hidden="true" />
      <h3>No requests recorded yet</h3>
      <p>Open Log Stream or refresh Dashboard, then return to see the timings.</p>
    </div> : <>
      <div className="ops-split ops-filters">
        <select aria-label="Filter by request" value={active} onChange={event => {
          setFilter(event.target.value)
          setSelection(null)
        }} className="console-button">
          <option value="">All requests</option>
          {categories.map(category => <option key={category}>{category}</option>)}
        </select>
        <div className="segment-control" role="group" aria-label="Request order">
          <button type="button" aria-pressed={!slowestFirst} onClick={() => {
            setSlowestFirst(false)
            setSelection(null)
          }}><Clock3 size={14} aria-hidden="true" />Latest</button>
          <button type="button" aria-pressed={slowestFirst} onClick={() => {
            setSlowestFirst(true)
            setSelection(null)
          }}><ArrowDownWideNarrow size={14} aria-hidden="true" />Slowest</button>
        </div>
      </div>
      <dl className="ops-strip ops-panel">
        <div><dt>Requests</dt><dd>{summary.count}</dd></div>
        <div><dt>Median</dt><dd>{duration(summary.median)}</dd></div>
        <div><dt>Slowest</dt><dd>{duration(summary.slowest)}</dd></div>
        <div><dt>HTTP errors</dt><dd className={summary.errors ? 'ops-bad' : ''}>{summary.errors}</dd></div>
      </dl>

      <div className="ops-duo ops-results">
        <div className="ops-panel ops-history">
          <h3>Request history</h3>
          <div className="ops-rows">
            {visible.map(item => <button type="button" key={item.id} aria-pressed={selected.id === item.id}
              onClick={() => {
                setSelection(item.id)
                if (window.matchMedia?.('(max-width: 800px)').matches) detail.current.focus()
              }}>
              <span>{item.category}</span>
              <span className={item.status >= 400 ? 'ops-bad' : 'ops-note'}>{item.status >= 400 ? 'HTTP ' + item.status : clock.format(item.recordedAt)}</span>
              <Bar value={item.elapsed} maximum={summary.slowest} />
              <span>{duration(item.elapsed)}</span>
            </button>)}
          </div>
        </div>
        <div className="ops-panel ops-details" aria-label="Request timing details" role="region" ref={detail} tabIndex={-1}>
          <Breakdown entry={selected} />
        </div>
      </div>
    </>}
    <p className="ops-note">Latest {TIMING_LIMIT} interactive requests only. Health polls, settings and sign-in are excluded.
      {' '}Timing history excludes filter values and event data. Reload or sign out to clear the history.</p>
  </section>
}
