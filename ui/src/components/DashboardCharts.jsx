import { memo, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { X } from 'lucide-react'
import { intervalScope, showLogs } from '../lib/dashboardDrill'
import { formatNumber } from '../utils'

const VOLUME = [['count', 'Logs', 'var(--accent)']]
const ACTIONS = [
  ['allow', 'Allowed', 'var(--dash-allowed)'],
  ['block', 'Blocked', 'var(--dash-blocked)'],
  ['redirect', 'Redirect', 'var(--dash-redirect)'],
]
const HOUR = 3600000
const BUCKETS = {
  '5m': [HOUR / 12, '5 min'],
  '15m': [HOUR / 4, '15 min'],
  hour: [HOUR, 'Hourly'],
  day: [24 * HOUR, 'Daily'],
  week: [168 * HOUR, 'Weekly'],
  month: [730.5 * HOUR, 'Monthly'],
}
const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' })
const date = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' })
const month = new Intl.DateTimeFormat('en-GB', { month: 'short', year: '2-digit' })
const timestamp = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short',
})
const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumSignificantDigits: 3 })

function legacyBucket(range) {
  if (range.endsWith('h')) return 'hour'
  if (range === '90d') return 'week'
  return ['180d', '365d'].includes(range) ? 'month' : 'day'
}

// Use the same time slots for both plots. The API omits periods with no rows
// and can omit action buckets even where other log types have data.
function timeline(data, width) {
  const periods = new Map()
  for (const row of data.logs_over_time || data.logs_per_hour || []) {
    periods.set(row.period, row)
  }
  for (const row of data.traffic_by_action || []) {
    periods.set(row.period, { ...periods.get(row.period), ...row })
  }
  const records = Array.from(periods.values(), row => ({ ...row, time: Date.parse(row.period) }))
    .filter(row => Number.isFinite(row.time)).sort((a, b) => a.time - b.time)
  const slots = []
  for (const row of records) {
    if (slots.length) {
      const distance = Math.round((row.time - slots.at(-1).time) / width)
      // The widest supported range spans 61 buckets. Bound gaps even for
      // incorrectly dated source logs, without synthesizing any event counts.
      if (distance > 1) slots.push(...Array(Math.min(61, distance - 1)).fill(null))
    }
    slots.push(row)
  }
  return slots
}

function buildPlot(slots, series) {
  const points = slots.map(row => {
    if (!row) return null
    let total = 0
    const bars = series.map(([key, label, color]) => {
      const count = row[key] ?? 0
      total += count
      return { label, color, count, top: total }
    })
    return { time: row.time, bars, total }
  })
  const peak = points.reduce((max, point) => Math.max(max, point?.total || 0), 0)
  const scale = 10 ** Math.floor(Math.log10(Math.max(1, peak / 4)))
  const step = [1, 2, 2.5, 5, 10].map(n => n * scale).find(n => Number.isInteger(n) && 4 * n >= peak)
  const ticks = Array.from({ length: Math.ceil(peak / step) + 1 }, (_, i) => i * step)
  return { points, ticks, ceiling: ticks.at(-1) }
}

function describe(point) {
  if (!point) return 'No logs reported for this interval'
  return [timestamp.format(point.time), ...point.bars.map(({ label, count }) => `${label} ${formatNumber(count)}`)].join(', ')
}

const Bars = memo(function Bars({ points, ticks, ceiling, formatter }) {
  const width = 100 / points.length
  const labelCount = Math.min(5, points.length)
  return <>
    {ticks.map(tick => (
      <div key={tick} className="dash-grid-line" style={{ bottom: `${100 * tick / ceiling}%` }}>
        <span>{compact.format(tick)}</span>
      </div>
    ))}
    <svg width="100%" height="100%" className="relative" aria-hidden="true">
      {points.map((point, index) => point?.bars.map(({ label, color, count, top }) => count > 0 && (
        <rect key={index + label} x={`${width * (index + 0.12)}%`} width={`${width * 0.76}%`}
          y={`${100 - top * 100 / ceiling}%`} height={`${count * 100 / ceiling}%`} fill={color} />
      )))}
    </svg>
    {Array.from({ length: labelCount }, (_, i) => {
      const index = Math.round(i * (points.length - 1) / Math.max(1, labelCount - 1))
      const point = points[index]
      return point && (
        <span key={i} className={`dash-tick ${i % 2 && i !== labelCount - 1 ? 'dash-extra-tick' : ''}`}
          style={{ left: `${width * (index + 0.5)}%` }}>
          {formatter.format(point.time)}
        </span>
      )
    })}
  </>
})

function Tooltip({ point, left }) {
  return <div className="dash-tooltip" aria-hidden="true" style={{ left: `clamp(96px, ${left}%, 100% - 96px)` }}>
    {!point ? describe(null) : <>
      <div className="dash-note mb-1">{timestamp.format(point.time)}</div>
      {point.bars.map(({ label, count, color }) => (
        <div key={label} className="flex justify-between gap-3">
          <span><i className="dash-key" style={{ background: color }} />{label}</span>
          <span>{formatNumber(count)} {point.bars.length > 1 && point.total > 0 &&
            <span className="dash-note">({Math.round(100 * count / point.total)}%)</span>}</span>
        </div>
      ))}
      {point.bars.length > 1 && <div className="flex justify-between mt-1 font-medium">
        <span>Total</span><span>{formatNumber(point.total)}</span>
      </div>}
    </>}
  </div>
}

function Chart({ title, slots, series, bucket, selected, onSelect, onProceed }) {
  // Isolating one action makes low-volume series readable without another API request.
  const [isolated, setIsolated] = useState(null)
  const plot = useMemo(() => buildPlot(slots, isolated ? [isolated] : series), [slots, series, isolated])
  const [active, setActive] = useState(null)
  const last = plot.points.length - 1
  const anchor = selected >= 0 ? selected : last
  const index = Math.min(active ?? anchor, last)
  const position = (index + 0.5) * 100 / plot.points.length
  const formatter = bucket === 'month' ? month : BUCKETS[bucket][0] <= HOUR ? clock : date
  const indexAt = event => {
    const { left, width } = event.currentTarget.getBoundingClientRect()
    return width ? Math.max(0, Math.min(last, Math.floor((event.clientX - left) * plot.points.length / width))) : index
  }
  const pointAt = event => setActive(indexAt(event))
  const activate = (index, plot) => {
    onSelect(slots[index], plot)
    // Keep the highlighted slot as the starting point after hiding the tooltip.
    if (slots[index]) setActive(null)
  }
  const onKeyDown = event => {
    const next = { ArrowLeft: index - 1, ArrowRight: index + 1, ArrowUp: index + 1, ArrowDown: index - 1, Home: 0, End: last }
    if (event.key === 'Escape') { setActive(null); onSelect(null); return }
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      activate(index, event.currentTarget)
      return
    }
    if (event.key === 'Tab' && !event.shiftKey && selected === index && onProceed(event.currentTarget)) {
      event.preventDefault()
      return
    }
    if (!Object.hasOwn(next, event.key)) return
    event.preventDefault()
    setActive(Math.max(0, Math.min(last, next[event.key])))
  }
  return (
    <section className="dash-card dash-chart">
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <h2 className="dash-title">{title}</h2>
        {series.length === 1 ? <span className="dash-note">{BUCKETS[bucket][1]}</span>
          : <div role="group" aria-label="Isolate a firewall action" className="dash-legend dash-note">
            {series.map(entry => (
              <button type="button" key={entry[0]} aria-pressed={isolated === entry}
                title={isolated === entry ? 'Show all actions' : `Show only ${entry[1].toLowerCase()} events`}
                onClick={() => setIsolated(isolated === entry ? null : entry)}>
                <i className="dash-key" style={{ background: entry[2] }} />{entry[1]}
              </button>
            ))}
          </div>}
      </div>
      {plot.ceiling > 0 ? (
        <div className="dash-plot" role="slider" tabIndex={0} aria-label={`${isolated?.[1] || title} by interval`}
          aria-describedby="chart-instructions" aria-valuemin={1} aria-valuemax={last + 1} aria-valuenow={index + 1} aria-valuetext={describe(plot.points[index])}
          onFocus={() => setActive(i => i ?? anchor)} onBlur={() => setActive(null)} onKeyDown={onKeyDown}
          onClick={event => activate(indexAt(event), event.currentTarget)} onPointerCancel={() => setActive(null)}
          onPointerMove={pointAt} onPointerDown={pointAt} onPointerLeave={event => {
            if (event.pointerType === 'mouse') setActive(null)
          }}>
          {selected >= 0 && <div className="dash-selected" style={{
            left: (100 * selected / slots.length) + '%', width: (100 / slots.length) + '%',
          }} />}
          <Bars {...plot} formatter={formatter} />
          {active != null && <>
            <div className="dash-marker" style={{ left: `${position}%` }} />
            <Tooltip point={plot.points[index]} left={position} />
          </>}
        </div>
      ) : <div className="dash-empty min-h-[194px]">
        {isolated ? `No ${isolated[1].toLowerCase()} events in this range`
          : series.length === 1 ? 'No logs in this range' : 'No allow, block or redirect actions in this range'}
      </div>}
    </section>
  )
}

export default memo(function DashboardCharts({ data, timeRange }) {
  const bucket = Object.hasOwn(BUCKETS, data.bucket) ? data.bucket : legacyBucket(timeRange)
  const slots = useMemo(() => timeline(data, BUCKETS[bucket][0]), [data, bucket])
  const [selection, select] = useState(null)
  const interval = useRef(null)
  const origin = useRef(null)
  const selected = selection ? slots.findIndex(row => row?.time === selection.time) : -1
  const row = slots[selected]
  const scope = row && intervalScope(row, bucket, data)

  // Reveal the commands once per explicit selection, including a second tap
  // on the same bar. A refresh may change counts without moving the viewport.
  useLayoutEffect(() => {
    if (selection) interval.current?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' })
  }, [selection])
  function onSelect(point, plot) {
    origin.current = plot
    select(point ? { time: point.time } : null)
  }
  function onProceed(plot) {
    if (plot !== origin.current || !interval.current) return false
    interval.current.querySelector('button').focus()
    return true
  }
  function clear() {
    select(null)
    origin.current?.focus()
  }
  function intervalKeyDown(event) {
    if (event.key === 'Escape') {
      event.preventDefault()
      clear()
    } else if (event.key === 'Tab' && event.shiftKey && event.target === interval.current.querySelector('button')
      && origin.current?.isConnected) {
      event.preventDefault()
      origin.current.focus()
    }
  }
  const shared = { slots, bucket, selected, onSelect, onProceed }
  return <>
    <div className="dash-pair">
      <Chart title="Log volume" series={VOLUME} {...shared} />
      <Chart title="Firewall actions" series={ACTIONS} {...shared} />
    </div>
    {slots.length > 0 && <>
      <p id="chart-instructions" className={row ? 'sr-only' : 'dash-note'}>
        Select a bar to inspect its logs. Use arrow keys to explore, Enter to select and Tab to reach the actions.
      </p>
      {row && <div className="dash-interval" ref={interval} role="region" aria-label="Selected interval" onKeyDown={intervalKeyDown}>
        <div className="flex-1" aria-live="polite">
          {scope ? <>
            <div>{timestamp.format(Date.parse(scope.time_from))}</div>
            <span className="dash-note">Until {timestamp.format(Date.parse(scope.time_to) + 1)} (exclusive)</span>
          </> : 'Interval boundaries unavailable. Refresh the dashboard.'}
        </div>
        <div className="dash-drill-actions">
          {scope && <>
            <button className="console-button primary" onClick={() => showLogs(scope)}>
              View {formatNumber(row.count)} logs
            </button>
            {ACTIONS.map(([key, label]) => row[key] > 0 && (
              <button key={key} className="console-button" onClick={() => showLogs({
                ...scope, log_type: 'firewall', rule_action: key,
              })}>{formatNumber(row[key])} {label.toLowerCase()}</button>
            ))}
          </>}
        </div>
        <button className="icon-button" aria-label="Clear selected interval" onClick={clear}><X size={17} /></button>
      </div>}
    </>}
  </>
})
