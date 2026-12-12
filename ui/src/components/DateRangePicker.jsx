import { lazy, Suspense, useState, useEffect, useRef, useCallback } from 'react'
import { CalendarDays, X } from 'lucide-react'
import { createPortal } from 'react-dom'
import 'react-day-picker/style.css'

const DayPicker = lazy(() => import('react-day-picker').then(({ DayPicker }) => ({ default: DayPicker })))
const localTime = d => [d.getHours(), d.getMinutes()].map(n => String(n).padStart(2, '0')).join(':')

export default function DateRangePicker({ isActive, timeFrom, timeTo, onApply, onClear, maxFilterDays }) {
  const [open, setOpen] = useState(false)
  const [range, setRange] = useState({ from: undefined, to: undefined })
  const [startTime, setStartTime] = useState('00:00')
  const [endTime, setEndTime] = useState('23:59')
  const [throughNow, setThroughNow] = useState(false)
  const openEnded = Boolean(isActive && timeFrom && !timeTo)
  const dialogRef = useRef(null)
  const returnFocusRef = useRef(null)

  // Close handler — restores focus
  const closePopup = useCallback(() => {
    setOpen(false)
    if (returnFocusRef.current) {
      returnFocusRef.current.focus()
      returnFocusRef.current = null
    }
  }, [])

  // Keep keyboard focus within the calendar dialog.
  useEffect(() => {
    if (!open || !dialogRef.current) return
    dialogRef.current.focus()
    const dialog = dialogRef.current
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') { e.stopPropagation(); closePopup(); return }
      if (e.key !== 'Tab') return
      const focusable = dialog.querySelectorAll('button:not(:disabled):not([tabindex="-1"]), input:not(:disabled), select:not(:disabled), a[href]')
      if (!focusable.length) return
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (e.shiftKey) {
        if (document.activeElement === dialog || document.activeElement === first) { e.preventDefault(); last.focus() }
      } else {
        if (document.activeElement === last) { e.preventDefault(); first.focus() }
      }
    }
    dialog.addEventListener('keydown', handleKeyDown)
    return () => dialog.removeEventListener('keydown', handleKeyDown)
  }, [open, closePopup])

  // Snapshot props into local state only when popover opens.
  // Intentionally depends on [open] alone — including isActive/timeFrom/timeTo
  // would reset the user's in-progress selection on every parent re-render.
  useEffect(() => {
    if (!open) return
    setThroughNow(openEnded)
    if (isActive && timeFrom) {
      const from = new Date(timeFrom)
      const to = timeTo ? new Date(timeTo) : new Date()
      if (!isNaN(from.getTime()) && !isNaN(to.getTime())) {
        setRange({ from, to })
        setStartTime(localTime(from))
        setEndTime(localTime(to))
        return
      } else {
        setRange({ from: undefined, to: undefined })
      }
    } else {
      setRange({ from: undefined, to: undefined })
    }
    setStartTime('00:00')
    setEndTime('23:59')
  }, [open]) // eslint-disable-line react-hooks/exhaustive-deps

  // Compute earliest allowed date based on maxFilterDays
  const earliestDate = maxFilterDays
    ? new Date(Date.now() - maxFilterDays * 86400000)
    : undefined

  const combineDateAndTime = (date, time) => {
    const [h = 0, m = 0] = (time || '').split(':').map(Number)
    const d = new Date(date)
    d.setHours(h || 0, m || 0, 0, 0)
    return d
  }

  const handleApply = () => {
    if (!range.from || !startTime || !endTime) return
    const effectiveTo = range.to || range.from
    const from = combineDateAndTime(range.from, startTime)
    if (throughNow) {
      // Dashboard cutoffs can include microseconds. Re-applying an unchanged
      // minute must preserve the exact lower bound and leave the end open.
      const unchanged = Math.floor(Date.parse(timeFrom) / 60000) === Math.floor(from.getTime() / 60000)
      const start = earliestDate && from < earliestDate ? earliestDate : from
      onApply({ time_from: unchanged ? timeFrom : start.toISOString(), time_to: null })
      closePopup()
      return
    }
    const to = combineDateAndTime(effectiveTo, endTime)
    const [first, last] = from > to ? [to, from] : [from, to]
    // The server uses an inclusive upper bound. Include the entire selected
    // minute down to PostgreSQL's microsecond precision, even on a single day.
    last.setSeconds(59, 999)
    const start = earliestDate && first < earliestDate ? earliestDate : first
    onApply({ time_from: start.toISOString(), time_to: last < start ? start.toISOString() : last.toISOString().replace('.999Z', '.999999Z') })
    closePopup()
  }

  const handleClear = () => {
    onClear()
    closePopup()
  }

  // Format the active range label
  const formatLabel = () => {
    if (!isActive || !timeFrom) return null
    const from = new Date(timeFrom)
    if (isNaN(from.getTime())) return null
    const fmt = (d) => d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
    const fmtTime = (d) => d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    if (!timeTo) return `Since ${fmt(from)} ${fmtTime(from)}`
    const to = new Date(timeTo)
    if (isNaN(to.getTime())) return null
    if (from.toDateString() === to.toDateString()) return `${fmt(from)} ${fmtTime(from)} → ${fmtTime(to)}`
    return `${fmt(from)} ${fmtTime(from)} → ${fmt(to)} ${fmtTime(to)}`
  }

  const label = formatLabel()

  return (
    <div className="relative flex items-center">
      <button
        onClick={() => { if (!open) returnFocusRef.current = document.activeElement; setOpen(!open) }}
        aria-haspopup="dialog" aria-expanded={open} aria-label="Custom date range"
        title="Custom date range"
        className={`p-1.5 rounded text-xs font-medium transition-all ${
          isActive
            ? 'bg-black text-white border border-gray-600'
            : 'text-gray-400 hover:text-gray-300 border border-transparent'
        }`}
      >
        <CalendarDays size={16} aria-hidden="true" />
      </button>
      {isActive && label && (
        <span className="ml-1 text-xs date-range-label" title={timeTo ? timeFrom + ' → ' + timeTo : timeFrom}>{label}</span>
      )}
      {open && createPortal(
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/50"
          onClick={event => { if (event.target === event.currentTarget) closePopup() }}>
          <div
            ref={dialogRef}
            tabIndex={-1}
            role="dialog"
            aria-modal="true"
            aria-label="Select custom date range"
            className="date-dialog relative z-10 bg-gray-950 border border-gray-700 rounded-lg shadow-lg p-3 max-w-[calc(100vw-2rem)] max-h-[calc(100dvh-2rem)] overflow-y-auto pb-[max(0.75rem,env(safe-area-inset-bottom))] focus:outline-none"
          >
            <div className="flex items-center justify-between mb-2">
              <h2 className="font-semibold text-sm">Custom date range</h2>
              <button className="icon-button" aria-label="Close calendar" onClick={closePopup}><X size={16} /></button>
            </div>
            <Suspense fallback={<div role="status" className="p-8 text-sm">Loading calendar…</div>}>
            <DayPicker
              mode={throughNow ? 'single' : 'range'}
              selected={throughNow ? range.from : range}
              onSelect={val => setRange(throughNow ? { from: val } : val || { from: undefined, to: undefined })}
              disabled={[{ after: new Date() }, ...(earliestDate ? [{ before: earliestDate }] : [])]}
              endMonth={new Date()}
              startMonth={earliestDate}
              classNames={{ root: 'rdp-dark' }}
            />
            </Suspense>
            <div className="flex flex-wrap items-center gap-2 mt-2 pt-2 border-t border-gray-800">
              <label htmlFor="drp-start-time" className="text-xs text-gray-500">From</label>
              <input
                id="drp-start-time"
                type="time"
                value={startTime}
                onChange={(e) => setStartTime(e.target.value)}
                className="bg-black border border-gray-700 rounded px-2 py-1 text-xs text-gray-300 focus:outline-none focus:border-teal-500 focus:ring-2 focus:ring-teal-500/20"
              />
              <label htmlFor="drp-end-time" className="text-xs text-gray-500">To</label>
              <input
                id="drp-end-time"
                type="time"
                disabled={throughNow}
                value={endTime}
                onChange={(e) => setEndTime(e.target.value)}
                className="bg-black border border-gray-700 rounded px-2 py-1 text-xs text-gray-300 focus:outline-none focus:border-teal-500 focus:ring-2 focus:ring-teal-500/20"
              />
              {openEnded && <label className="flex items-center gap-1 text-xs">
                <input type="checkbox" className="ui-checkbox" checked={throughNow}
                  onChange={event => setThroughNow(event.target.checked)} />
                Through now
              </label>}
            </div>
            <div className="flex gap-2 mt-2">
              <button
                type="button"
                onClick={handleApply}
                disabled={!range.from || !startTime || !endTime}
                className="flex-1 px-3 py-1.5 rounded text-xs font-medium bg-teal-600 text-white hover:bg-teal-500 transition-colors disabled:opacity-40 disabled:cursor-not-allowed"
              >
                Apply
              </button>
              <button
                type="button"
                onClick={handleClear}
                className="px-3 py-1.5 rounded text-xs font-medium text-gray-400 hover:text-gray-200 border border-gray-700 hover:border-gray-600 transition-colors"
              >
                Clear
              </button>
            </div>
          </div>
        </div>, document.body
      )}
    </div>
  )
}
