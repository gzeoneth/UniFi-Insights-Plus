import { Columns2, Pin, X } from 'lucide-react'
import { formatDateTime, formatTime } from '../utils'

export const MAX_PINS = 4
export const pinLetter = index => 'ABCD'[index]

// A retained ID can be reused after a database reset. Don't pair it with
// another event or replace an unavailable record with a cached snapshot.
export function sameEvent(a, b) {
  return a.id === b.id && a.timestamp === b.timestamp
}

export function PinButton({ event, pinned, full, onToggle, rowIndex }) {
  const compact = rowIndex != null
  const disabled = !pinned && full
  const action = pinned ? 'Unpin' : 'Pin'
  const title = disabled ? 'Remove a pin to add another event' : pinned ? 'Unpin this event' : 'Pin to compare events'
  return <button type="button" className={compact ? 'log-pin-button' : 'log-tool log-pin-detail'}
    data-pin-index={rowIndex} data-pinned={pinned}
    title={title} aria-label={action + (compact ? ' event ' + event.id : ' selected event')}
    disabled={disabled} onClick={e => { e.stopPropagation(); onToggle(event) }}>
    <Pin size={15} fill={pinned ? 'currentColor' : 'none'} aria-hidden="true" />
    {!compact && <span>{pinned ? 'Pinned' : 'Pin'}</span>}
  </button>
}

export function PinTray({ pins, onToggle, onCompare, onClear }) {
  return <div className="log-pin-tray" role="region" aria-label="Pinned events">
    <div className="log-pin-list">
      <span className="log-pin-count" aria-live="polite">{pins.length} of {MAX_PINS} pinned</span>
      {pins.map((pin, i) => (
        <button key={pin.id} type="button" className="log-pin-item"
          title={'Unpin #' + pin.id + ' · ' + formatDateTime(pin.timestamp)}
          aria-label={'Remove pinned event ' + pin.id} onClick={() => onToggle(pin)}>
          <b>{pinLetter(i)}</b><time dateTime={pin.timestamp}>{formatTime(pin.timestamp)}</time><X size={13} aria-hidden="true" />
        </button>
      ))}
    </div>
    <span className="log-pin-note">{pins.length < 2 ? 'Pin one more event to compare' : 'Pins clear when you leave Log Stream'}</span>
    <button className="log-pin-clear" type="button" onClick={onClear}>Clear pins</button>
    <button type="button" className="log-tool log-primary" disabled={pins.length < 2} aria-haspopup="dialog"
      onClick={onCompare}><Columns2 size={15} aria-hidden="true" /> Compare</button>
  </div>
}
