import { useEffect, useState } from 'react'
import { fetchLogsBatch } from '../api'
import { formatDateTime, getInterfaceName } from '../utils'
import { pinLetter, sameEvent } from './EventPins'
import './eventComparison.css'

const FIELDS = [
  ['Event type', 'log_type'], ['Action', 'rule_action'], ['Direction', 'direction'],
  ['Occurrences', 'occurrence_count'], ['Last seen', 'last_seen_at'],
  ['Source IP', 'src_ip'], ['Source port', 'src_port'], ['Source device', 'src_device_name'],
  ['Destination IP', 'dst_ip'], ['Destination port', 'dst_port'], ['Destination device', 'dst_device_name'],
  ['Protocol', 'protocol'], ['Service', 'service_name'], ['Rule', 'rule_name'], ['Rule description', 'rule_desc'],
  ['Inbound interface', 'interface_in'], ['Outbound interface', 'interface_out'],
  ['Hostname', 'hostname'], ['DNS query', 'dns_query'], ['DNS type', 'dns_type'], ['DNS answer', 'dns_answer'],
  ['DHCP event', 'dhcp_event'], ['Wi-Fi event', 'wifi_event'],
  ['IPS signature', 'ips_signature'], ['IPS severity', 'ips_severity'], ['IPS risk', 'ips_risk'],
  ['Country', 'geo_country'], ['ASN', 'asn_name'], ['IP reputation', 'threat_score'],
]

function present(key, value) {
  if (value == null || value === '') return null
  if (key === 'threat_score') return value + '%'
  if (key === 'interface_in' || key === 'interface_out') {
    const label = getInterfaceName(value)
    if (label && label !== value) return label + ' (' + value + ')'
  }
  return String(value)
}

function compare(rows) {
  const fields = []
  for (const [title, key] of FIELDS) {
    if (key === 'occurrence_count' && !rows.some(row => row.occurrence_count > 1)) continue
    const values = rows.map(row => present(key, row[key]))
    if (values.every(value => value === null)) continue
    fields.push({ title, key, values, differs: values.some(value => value !== values[0]) })
  }
  return fields
}

function ComparisonFields({ rows }) {
  const [onlyChanges, setOnlyChanges] = useState(false)
  const fields = compare(rows)
  const differences = fields.filter(field => field.differs)
  const shown = onlyChanges ? differences : fields
  return <>
    <div className="event-compare-options">
      <span aria-live="polite">{differences.length} of {fields.length} fields differ</span>
      <label><input className="ui-checkbox" type="checkbox" checked={onlyChanges}
        onChange={e => setOnlyChanges(e.target.checked)} /> Differences only</label>
    </div>
    <div className="event-compare-scroll" tabIndex={0} role="region" aria-label="Event comparison">
      {shown.length ? <table aria-label="Compared event fields" style={{ '--pin-count': rows.length }}>
        <thead><tr>
          <th scope="col">Field</th>
          {rows.map(row => <th key={row.id} scope="col">
            <b>{row.letter}</b>
            <time dateTime={row.timestamp} title={row.timestamp}>{formatDateTime(row.timestamp)}</time>
            <small>#{row.id}</small>
          </th>)}
        </tr></thead>
        <tbody>{shown.map(({ title, key, values, differs }) => <tr key={key} data-diff={differs}>
          <th scope="row">{title}</th>
          {values.map((value, i) => <td key={rows[i].id} data-changed={value !== values[0]}>
            <b aria-hidden="true">{rows[i].letter}</b>
            <span>{value !== values[0] && <span className="sr-only">Different from {rows[0].letter}. </span>}
              {value ?? <span aria-label="No value">—</span>}</span>
          </td>)}
        </tr>)}</tbody>
      </table> : <p className="event-compare-empty">{onlyChanges ? 'No fields differ.' : 'No comparable fields were recorded.'}</p>}
    </div>
  </>
}

export default function EventComparison({ pins, onRemove }) {
  const [requested, setRequested] = useState(pins)
  const [result, setResult] = useState(null)
  useEffect(() => {
    const controller = new AbortController()
    const { signal } = controller
    async function load() {
      try {
        const records = await fetchLogsBatch(requested.map(pin => pin.id), { signal })
        if (!Array.isArray(records)) throw new Error()
        // Hold only the displayed fields, and never trust the server's row order.
        const rows = requested.flatMap(pin => {
          const record = records.find(item => sameEvent(pin, item))
          if (!record) return []
          const fields = Object.fromEntries(FIELDS.map(([, key]) => [key, record[key]]))
          return [{ ...pin, ...fields }]
        })
        if (!signal.aborted) setResult({ rows })
      } catch {
        if (!signal.aborted) setResult({ failed: true })
      }
    }
    queueMicrotask(() => { if (!signal.aborted) load() })
    return () => controller.abort()
  }, [requested])

  const retry = () => { setResult(null); setRequested([...pins]) }
  const missing = result?.rows ? pins.filter(pin => !result.rows.some(row => sameEvent(pin, row))) : []
  const rows = pins.flatMap((pin, i) => {
    const record = result?.rows?.find(row => sameEvent(pin, row))
    return record ? [{ ...record, letter: pinLetter(i) }] : []
  })

  return <>
    {!result && <p className="event-compare-empty" role="status">Loading pinned events…</p>}
    {result?.failed && <div className="log-alert" role="alert">
      <span>Could not load the pinned events.</span>
      <button type="button" className="log-tool" onClick={retry}>Retry</button>
    </div>}
    {missing.length > 0 && <div className="event-compare-missing" role="status">
      <p>Some events changed or are no longer available. Retention may have removed them.</p>
      {missing.map(pin => <button type="button" className="log-tool" key={pin.id}
        onClick={() => onRemove(pin)}>Remove #{pin.id}</button>)}
      <button type="button" className="log-tool" onClick={retry}>Retry</button>
    </div>}
    {rows.length >= 2 && <ComparisonFields rows={rows} />}
    {result?.rows && rows.length < 2 && <p className="event-compare-empty">Pin at least two available events to compare.</p>}
  </>
}
