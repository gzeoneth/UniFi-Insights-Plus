import { memo, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { ArrowDown, ArrowUp, ArrowRightLeft, ChevronRight, EyeOff, Inbox, MoveRight, Pin, ShieldCheck, Undo2 } from 'lucide-react'
import { MAX_PINS, PinButton, sameEvent } from './EventPins'
import { ruleExclusionGroup } from './ExclusionProfiles'
import {
  formatTime, formatDateShort, FlagIcon, countryName, getInterfaceName, formatServiceName, resolveIpSublines,
  normalizeRuleDesc, decodeThreatCategories,
} from '../utils'
import { getThreatLevel } from '../lib/threatPresentation'
import IPCell from './IPCell'
import { PORT_SERVICE_DESCRIPTION } from '../lib/identityPresentation'

const TYPE = { firewall: 'Firewall', dhcp: 'DHCP', dns: 'DNS', wifi: 'Wi-Fi', system: 'System', ids: 'IDS' }
const DIRECTION = { inbound: ArrowDown, outbound: ArrowUp, inter_vlan: ArrowRightLeft, nat: Undo2, vpn: ShieldCheck }
const EMPTY = new Set()
const OVERSCAN = 8

// Desktop and compact rows use fixed heights. Details open separately, so
// switching events never changes the scroll range or the current row offset.
function useRowWindow(scrollRef, count) {
  const [range, setRange] = useState({ start: 0, end: 32, height: 58 })
  const windowed = count > 32
  useLayoutEffect(() => {
    const el = scrollRef?.current
    if (!el || !windowed) return
    let height
    const update = () => {
      const first = Math.floor(el.scrollTop / height)
      const start = Math.max(0, Math.min(first - OVERSCAN, count - 1))
      const end = first + Math.ceil(el.clientHeight / height) + OVERSCAN + 1
      setRange(old => old.start === start && old.end === end && old.height === height ? old : { start, end, height })
    }
    const measure = () => {
      height = parseFloat(getComputedStyle(el).getPropertyValue('--log-row-height')) || 58
      update()
    }
    measure()
    const observer = typeof ResizeObserver === 'function' ? new ResizeObserver(measure) : null
    observer?.observe(el)
    el.addEventListener('scroll', update, { passive: true })
    return () => { observer?.disconnect(); el.removeEventListener('scroll', update) }
  }, [windowed, count, scrollRef])
  return windowed && scrollRef ? { ...range, end: Math.min(count, range.end) } : { start: 0, end: count, height: 0 }
}

function columns(hidden, canPin) {
  return [
    canPin && ['pin', 'Pin to compare'],
    ['time', 'Time'], ['event', 'Event'], ['source', 'Source'], ['direction', 'Direction'], ['destination', 'Destination'],
    ['service', hidden.has('proto') ? 'Service' : 'Service / Proto'], ['network', 'Network'],
    !hidden.has('rule') && ['rule', 'Rule / Info'],
    (!hidden.has('asn') || !hidden.has('country')) && ['origin', hidden.has('country') ? 'ASN' : hidden.has('asn') ? 'Country' : 'Country / ASN'],
    (!hidden.has('threat') || !hidden.has('categories')) && ['reputation', hidden.has('threat') ? 'Categories' : 'AbuseIPDB'],
  ].filter(Boolean)
}

const LogRow = memo(function LogRow({ log, index, isExpanded, onToggle, hidden, uiSettings, onHideAllow, onPin, pinned, full }) {
  const firewall = log.log_type === 'firewall'
  const action = log.rule_action || log.dhcp_event || log.wifi_event || (firewall ? 'unknown' : '')
  const grouped = log.occurrence_count > 1
  const type = log.event_source === 'unifi_ips' ? 'UniFi IPS' : TYPE[log.log_type] || log.log_type
  const Direction = DIRECTION[log.direction] || MoveRight
  const info = log.ips_signature || (firewall ? (normalizeRuleDesc(log.rule_desc) || log.rule_name)
    : (log.dns_query || log.hostname || log.wifi_event))
  const show = key => !hidden.has(key)
  const countryDisplay = uiSettings?.ui_country_display || 'flag_name'
  const { srcSubline, dstSubline } = uiSettings?.ui_ip_subline === 'asn_or_abuse' ? resolveIpSublines(log) : {}
  const highlight = uiSettings?.ui_block_highlight !== 'off' && log.rule_action === 'block'
    && (log.threat_score ?? 0) >= (uiSettings?.ui_block_highlight_threshold ?? 0)
  const level = getThreatLevel(log.threat_score)
  const categories = decodeThreatCategories(log.threat_categories)
  const networkIn = log.interface_in ? getInterfaceName(log.interface_in) : log.interface_out ? 'Gateway' : '—'
  const networkOut = log.interface_out ? getInterfaceName(log.interface_out) : null
  return <tr className={'log-row' + (highlight ? ' log-blocked' : '')} aria-rowindex={index + 2}
    data-active={isExpanded} data-pinned={pinned} onClick={() => onToggle(log.id)}>
    {onPin && <td className="log-pin-cell" onClick={e => e.stopPropagation()}>
      <PinButton event={log} pinned={pinned} full={full} onToggle={onPin} rowIndex={index} />
    </td>}
    <td className="log-time">
      <button type="button" data-index={index} aria-label={'View event ' + log.id + (grouped ? `, ${log.occurrence_count} grouped events` : '')} aria-haspopup="dialog" aria-expanded={isExpanded}>
        <ChevronRight size={14} aria-hidden="true" />
        <time dateTime={log.timestamp}>{formatTime(log.timestamp)}<small>{formatDateShort(log.timestamp)}</small></time>
      </button>
    </td>
    <td className="log-event">
      {show('threat') && log.threat_score > 0 && <span className="log-risk-compact" title="AbuseIPDB score">{log.threat_score}%</span>}
      {action && <span className="log-action" data-action={action} title={action}>{action}</span>}
      {grouped ? <span className="log-sub log-group" title={`${log.occurrence_count} grouped ${type} events · ${log.timestamp} – ${log.last_seen_at || 'Unknown'}`}>
        <b aria-hidden="true">×{log.occurrence_count}</b>
        <span className="sr-only">{log.occurrence_count} grouped {type} events</span><span aria-hidden="true">{type}</span>
      </span> : <span className={action ? 'log-sub' : ''}>{type}</span>}
    </td>
    <td className="log-source">
      <IPCell ip={log.src_ip} port={log.src_port} deviceName={log.src_device_name} identitySource={log.src_identity_source}
        vlan={log.src_device_vlan} networkLabel={log.src_device_network} subline={srcSubline} />
    </td>
    <td className="log-direction" title={log.direction}>
      <Direction size={15} aria-hidden="true" /><span className="sr-only">{log.direction}</span>
    </td>
    <td className="log-destination">
      <IPCell ip={log.dst_ip} port={log.dst_port} deviceName={log.dst_device_name} identitySource={log.dst_identity_source}
        vlan={log.dst_device_vlan} networkLabel={log.dst_device_network} subline={dstSubline} />
    </td>
    <td className="log-service" title={PORT_SERVICE_DESCRIPTION}>
      <span>{formatServiceName(log.service_name)}</span>
      {show('proto') && log.protocol && <small>{log.protocol.toUpperCase()}</small>}
    </td>
    <td className="log-network" title={[networkIn, networkOut].filter(Boolean).join(' → ')}>
      <span>{networkIn}</span>{networkOut && <small>→ {networkOut}</small>}
    </td>
    {show('rule') && <td className="log-rule">
      <div className="flex items-center gap-1">
        <span className="truncate" title={info}>{info || '—'}</span>
        {onHideAllow && ruleExclusionGroup(log) && <button type="button" title="Hide matching allow events"
          aria-label="Hide matching allow events" onClick={e => { e.stopPropagation(); onHideAllow(log) }}>
          <EyeOff size={14} aria-hidden="true" />
        </button>}
      </div>
    </td>}
    {(show('country') || show('asn')) && <td className="log-origin">
      {show('country') && <span title={countryName(log.geo_country)}>
        {log.geo_country && countryDisplay !== 'name_only' && <FlagIcon code={log.geo_country} />}
        {(!log.geo_country || countryDisplay !== 'flag_only') && (log.geo_country || '—')}
      </span>}
      {show('asn') && <small title={log.asn_name}>{log.asn_name || '—'}</small>}
    </td>}
    {(show('threat') || show('categories')) && <td className="log-reputation">
      {show('threat') && <span title={categories || undefined}>
        {level ? <><i className={level.dot} />{log.threat_score}%</> : '—'}
      </span>}
      {show('categories') && categories && <small title={categories}>{categories}</small>}
    </td>}
  </tr>
})

function LogTable({ logs, loading, failed, expandedId, onToggleExpand, hiddenColumns = EMPTY, uiSettings, onHideAllow, scrollRef, onSort, sort, order, pins = [], onPin }) {
  const hidden = useMemo(() => uiSettings?.ui_ip_subline === 'asn_or_abuse'
    ? new Set([...hiddenColumns, 'asn']) : hiddenColumns, [hiddenColumns, uiSettings?.ui_ip_subline])
  const cols = columns(hidden, onPin)
  const tableRef = useRef(null)
  const { start, end, height } = useRowWindow(scrollRef, logs.length)
  const pad = size => size > 0 ? <tr aria-hidden="true"><td colSpan={cols.length} style={{ height: size * height }} /></tr> : null

  // Keep keyboard navigation across the window boundary without making every
  // off-screen row part of the DOM.
  const onKeyDown = event => {
    if (!['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(event.key)) return
    const pinColumn = event.target.dataset.pinIndex != null
    const index = Number(pinColumn ? event.target.dataset.pinIndex : event.target.dataset.index)
    if (!Number.isInteger(index)) return
    const target = event.key === 'Home' ? 0 : event.key === 'End' ? logs.length - 1
      : index + (event.key === 'ArrowUp' ? -1 : 1)
    if (target < 0 || target >= logs.length) return
    event.preventDefault()
    const focusRow = () => {
      const pin = pinColumn && tableRef.current?.querySelector('[data-pin-index="' + target + '"]:enabled')
      const button = pin || tableRef.current?.querySelector('[data-index="' + target + '"]')
      button?.focus()
    }
    if (target < start || target >= end) {
      scrollRef.current.scrollTop = target * height
      requestAnimationFrame(() => requestAnimationFrame(focusRow))
    } else focusRow()
  }

  if (loading) return <div className="log-skeleton" role="status">
    <span className="sr-only">Loading events</span>
    {Array.from({ length: 10 }, (_, i) => <div key={i}><span /><span /><span /><span /></div>)}
  </div>
  if (!logs.length) return failed ? null : <div className="log-empty" role="status">
    <Inbox size={26} aria-hidden="true" />
    <strong>No matching events</strong>
    <p>Try a wider time range or clear a filter. Check gateway logging if you expected traffic here.</p>
  </div>

  return <table ref={tableRef} className="log-table" aria-label="Log events" aria-rowcount={logs.length + 1} onKeyDown={onKeyDown}>
    <thead><tr aria-rowindex="1">
      {cols.map(([key, label]) => <th key={key} scope="col" aria-label={label} className={'log-' + key}
        aria-sort={key === 'time' && sort === 'timestamp' ? (order === 'asc' ? 'ascending' : 'descending') : undefined}>
        {key === 'pin' ? <Pin size={13} aria-hidden="true" /> : key === 'time' && onSort ? <button type="button" onClick={onSort} title="Reverse chronological order">
          Time {order === 'asc' ? <ArrowUp size={13} aria-hidden="true" /> : <ArrowDown size={13} aria-hidden="true" />}
        </button> : key === 'direction' ? <span className="sr-only">{label}</span> : label}
      </th>)}
    </tr></thead>
    <tbody>
      {pad(start)}
      {logs.slice(start, end).map((log, offset) => <LogRow key={log.id} log={log} index={start + offset}
        isExpanded={expandedId === log.id} onHideAllow={onHideAllow} onToggle={onToggleExpand}
        hidden={hidden} uiSettings={uiSettings} onPin={onPin} full={pins.length >= MAX_PINS}
        pinned={pins.some(pin => sameEvent(pin, log))} />)}
      {pad(logs.length - end)}
    </tbody>
  </table>
}

export default memo(LogTable)
