import { useEffect, useRef, useState } from 'react'
import { Check, ChevronDown, Search, SlidersHorizontal, X } from 'lucide-react'
import { fetchServices, fetchInterfaces, fetchProtocols } from '../api'
import { filterVisibleRanges } from '../utils'
import DateRangePicker from './DateRangePicker'
import { readPreference, writePreference } from '../lib/preferences'
import { FILTER_FIELDS, readFilterRules } from '../lib/fieldFilterRules'

const TIME_RANGES = ['1h', '6h', '24h', '7d', '30d', '60d', '90d', '180d', '365d']
const TYPE = { firewall: 'Firewall', dns: 'DNS', dhcp: 'DHCP', wifi: 'Wi-Fi', system: 'System' }
const ACTION = { allow: 'Allow', block: 'Block', redirect: 'Redirect', unknown: 'Unknown' }
const DIRECTION = { inbound: 'Inbound', outbound: 'Outbound', inter_vlan: 'Inter-VLAN', nat: 'NAT', local: 'Local' }
const LABELS = {
  log_type: 'Type', rule_action: 'Action', direction: 'Direction', vpn_only: 'VPN only',
  src_ip: 'Source IP', dst_ip: 'Destination IP', rule_name: 'Rule', interface: 'Interface',
  src_port: 'Source port', dst_port: 'Destination port', protocol: 'Protocol', service: 'Service',
  country: 'Country', asn: 'ASN', threat_min: 'Minimum score',
}
const LOADERS = { interface: fetchInterfaces, protocol: fetchProtocols, service: fetchServices }
const PREF = 'unifi-log-insight:log-filter-panel-open'
const NAMES = {
  log_type: { ...TYPE, ids: 'IDS' },
  rule_action: ACTION,
  direction: { ...DIRECTION, vpn: 'VPN' },
  security_event: { ips: 'IPS', unparsed_cef: 'Unparsed CEF' },
}
const NEGATABLE = new Set(['src_ip', 'dst_ip', 'src_port', 'dst_port', 'rule_action', 'rule_name', 'country', 'service', 'asn', 'protocol'])
const CONDITIONS = { ...Object.fromEntries(FILTER_FIELDS), hostname_exact: 'Exact hostname',
  rule_name_exact: 'Exact rule', rule_desc_exact: 'Exact description' }

function displayValue(field, text) {
  if (!Object.hasOwn(NAMES, field)) return text
  return text.split(',').map(part => {
    const key = part.trim()
    return Object.hasOwn(NAMES[field], key) ? NAMES[field][key] : key
  }).join(', ')
}

function filterLabel(field, value) {
  if (value === true) return LABELS[field]
  const text = String(value)
  const exclude = NEGATABLE.has(field) && text.startsWith('!')
  return LABELS[field] + (exclude ? ' excludes ' : ' · ') + displayValue(field, exclude ? text.slice(1) : text)
}

function conditionLabel({ field, operator, value }) {
  const name = CONDITIONS[field] || field
  if (operator === 'missing') return name + ' is missing'
  if (operator === 'present') return name + ' has a value'
  return name + (operator === 'exclude' ? ' excludes ' : ' includes ') + displayValue(field, value)
}

function ChoiceGroup({ field, choices, value, disabled, update, children }) {
  const selected = value ? value.split(',') : []
  const toggle = key => {
    const next = selected.includes(key) ? selected.filter(item => item !== key) : [...selected, key]
    update({ [field]: next.join(',') || null })
  }
  return <div className="log-choices" role="group" aria-label={LABELS[field]}>
    <span>{LABELS[field]}</span>
    <button type="button" disabled={disabled} aria-pressed={!value} onClick={() => update({ [field]: null })}>Any</button>
    {Object.entries(choices).map(([key, label]) =>
      <button type="button" key={key} disabled={disabled} aria-pressed={selected.includes(key)}
        onClick={() => toggle(key)}>{label}</button>)}
    {children}
  </div>
}

function optionLabel(item, field) {
  if (field !== 'interface') return field === 'protocol' ? item.toUpperCase() : item
  const { name, label, description, iface_type, vlan_id } = item
  const title = iface_type === 'vpn' ? description : label && name !== label ? label : description
  const type = iface_type === 'vlan' && vlan_id != null ? 'VLAN ' + vlan_id
    : ['wan', 'vpn'].includes(iface_type) ? iface_type.toUpperCase() : ''
  return [title, name, type].filter(Boolean).join(' · ')
}

// Load large suggestion lists only on demand. Keep selections in the applied
// filters so switching a view or drilling into logs can never leave stale tags.
function MultiSelect({ field, value, update, prefetched }) {
  const [items, setItems] = useState(null)
  const [open, setOpen] = useState(false)
  const [search, setSearch] = useState('')
  const [error, setError] = useState(false)
  const options = prefetched || items
  useEffect(() => {
    if (!open || options || error) return
    let current = true
    LOADERS[field]().then(data => {
      if (current) setItems(data[field + 's'] || [])
    }).catch(() => { if (current) setError(true) })
    return () => { current = false }
  }, [open, options, error, field])

  const selected = value?.split(',') || []
  const toggle = key => {
    const next = selected.includes(key) ? selected.filter(item => item !== key) : [...selected, key]
    update({ [field]: next.join(',') || null })
  }
  const query = search.toLowerCase()
  const choices = open && options ? options.filter(item =>
    !query || optionLabel(item, field).toLowerCase().includes(query) ||
      item.description?.toLowerCase().includes(query) || item.label?.toLowerCase().includes(query)
  ).slice(0, 50) : []

  return <div className="log-multiselect" onBlur={event => {
    if (!event.currentTarget.contains(event.relatedTarget)) { setOpen(false); setSearch('') }
  }} onKeyDown={event => {
    if (event.key === 'Escape') {
      event.stopPropagation()
      event.currentTarget.querySelector('input').focus()
      setOpen(false)
    }
  }}>
    <label>{LABELS[field]}
      <input className="log-input" value={search} placeholder={value || 'Any'} autoComplete="off"
        onFocus={() => setOpen(true)} onClick={() => setOpen(true)}
        onChange={e => { setSearch(e.target.value); setOpen(true) }}
        onKeyDown={e => {
          if (e.key === 'ArrowDown') {
            e.preventDefault()
            setOpen(true)
            e.currentTarget.closest('.log-multiselect').querySelector('button')?.focus()
          }
        }} />
    </label>
    {open && <div className="log-options">
      {error && !options ? <button type="button" onClick={() => setError(false)}>Loading failed. Retry</button>
        : !options ? <p>Loading…</p> : !choices.length ? <p>No matches</p> : choices.map(item => {
          const key = item.name ?? item
          const checked = selected.includes(key)
          return <button key={key} type="button" aria-pressed={checked} onClick={() => toggle(key)}>
            <Check size={14} className={checked ? '' : 'invisible'} aria-hidden="true" />
            {optionLabel(item, field)}
          </button>
        })}
    </div>}
  </div>
}

export default function FilterBar({ filters, onChange, maxFilterDays, prefetchedInterfaces, hiddenLogTypes, focusSearch, onSearchFocused }) {
  const ipInput = useRef(null)
  const searchInput = useRef(null)
  useEffect(() => {
    if (!focusSearch) return
    const input = focusSearch.field === 'ip' ? ipInput.current : searchInput.current
    input?.focus()
    input?.select()
    onSearchFocused?.()
  }, [focusSearch, onSearchFocused])
  const [expanded, setExpanded] = useState(() => readPreference(PREF, false, value => typeof value === 'boolean'))
  useEffect(() => { writePreference(PREF, expanded) }, [expanded])
  const visibleRanges = filterVisibleRanges(TIME_RANGES, maxFilterDays)
  const types = Object.fromEntries(Object.entries(TYPE).filter(([key]) => !hiddenLogTypes?.has(key)))

  // Correct both constraints in a single update, preserving explicit intervals.
  useEffect(() => {
    const corrections = {}
    if (maxFilterDays != null && filters.time_range && !visibleRanges.includes(filters.time_range)) {
      corrections.time_range = visibleRanges.at(-1)
    }
    if (hiddenLogTypes?.size && filters.log_type) {
      const allowed = filters.log_type.split(',').filter(type => !hiddenLogTypes.has(type)).join(',')
      if (allowed !== filters.log_type) corrections.log_type = allowed || null
    }
    if (Object.keys(corrections).length) onChange({ ...filters, ...corrections })
  }, [maxFilterDays, hiddenLogTypes, filters, onChange]) // eslint-disable-line react-hooks/exhaustive-deps

  // A single user-driven debounce, scoped to the current query. No timers run
  // on mount, when restoring a view, or when external filters replace a draft.
  const [draft, setDraft] = useState(null)
  const pending = draft?.base === filters ? draft.values : null
  const commit = patch => {
    setDraft(null)
    const normalized = { ...pending, ...patch }
    if (normalized.rule_name) normalized.rule_name = normalized.rule_name.replace(/\]\s+/g, ']')
    if (Object.keys(normalized).some(key => (filters[key] ?? null) !== normalized[key])) {
      onChange({ ...filters, ...normalized })
    }
  }
  useEffect(() => {
    if (!pending) return
    const timer = setTimeout(() => commit({}), 400)
    return () => clearTimeout(timer)
  }, [pending]) // eslint-disable-line react-hooks/exhaustive-deps

  const input = (key, label, placeholder, title, quick = false) => {
    const value = (pending && key in pending ? pending[key] : filters[key]) ?? ''
    return <div className={quick ? 'log-search' : ''}>
      <label>
        {quick ? <Search size={15} aria-hidden="true" /> : label}
        <input type="text" className="log-input" aria-label={label} placeholder={placeholder}
          ref={key === 'ip' ? ipInput : key === 'search' ? searchInput : undefined}
          value={value} title={title} autoComplete="off" spellCheck="false" maxLength={4096}
          onChange={e => setDraft({ base: filters, values: { ...pending, [key]: e.target.value || null } })}
          onBlur={event => {
            // A choice or range change commits the pending text with its own patch.
            if (pending && !event.relatedTarget?.closest('.log-choices, .log-search, .log-time-range, .log-fields, .log-tags')) commit({})
          }}
          onKeyDown={e => {
            if (e.key === 'Enter' && pending) commit({})
            if (e.key === 'Escape') setDraft(null)
          }} />
      </label>
      {value !== '' && <button type="button" aria-label={'Clear ' + label} onMouseDown={e => e.preventDefault()}
        onClick={() => commit({ [key]: null })}><X size={14} aria-hidden="true" /></button>}
    </div>
  }
  const active = Object.entries(LABELS).filter(([key]) => filters[key] != null && filters[key] !== '' && filters[key] !== false)
  const conditions = readFilterRules(filters.filter_rules)
  const changed = active.length || filters.ip || filters.search || filters.time_range !== '24h' || (filters.filter_rules && filters.filter_rules !== '[]')
  const reset = () => {
    setDraft(null)
    onChange({ time_range: '24h', time_from: null, time_to: null, page: 1, per_page: filters.per_page || 50,
      sort: filters.sort, order: filters.order, filter_rules: null })
  }
  const setRange = range => commit({ time_range: range, time_from: null, time_to: null })

  return <>
    {input('ip', 'IP address or subnet', 'IP address or subnet', 'Exact IP or CIDR, partial text or contains: for text. Prefix with ! to exclude.', true)}
    {input('search', 'Search raw log', 'Search raw log', 'Prefix with ! to exclude matching messages.', true)}
    <div className="log-time-range">
      <select aria-label="Time range" value={filters.time_range || ''} onChange={e => setRange(e.target.value)}>
        {!filters.time_range && <option value="" disabled>Custom</option>}
        {visibleRanges.map(range => <option key={range} value={range}>Last {range}</option>)}
      </select>
      <DateRangePicker isActive={!filters.time_range && !!(filters.time_from || filters.time_to)}
        timeFrom={filters.time_from} timeTo={filters.time_to} maxFilterDays={maxFilterDays}
        onApply={range => commit({ time_range: null, ...range })} onClear={() => setRange('24h')} />
    </div>
    <button type="button" className="log-tool" aria-expanded={expanded} aria-controls="log-filters-panel"
      onClick={() => setExpanded(v => !v)}>
      <SlidersHorizontal size={15} aria-hidden="true" /> Filters{active.length ? ' (' + active.length + ')' : ''}
      <ChevronDown size={13} aria-hidden="true" />
    </button>
    {Boolean(changed) && <div className="log-tags">
      {active.map(([key]) => {
        const text = filterLabel(key, filters[key])
        return <button type="button" key={key} title={text} aria-label={'Remove ' + text} onClick={() => commit({ [key]: null })}>
          <span className="truncate">{text}</span><X size={12} aria-hidden="true" />
        </button>
      })}
      {conditions.map((rule, index) => {
        const text = conditionLabel(rule)
        return <button type="button" key={index} title={text} aria-label={'Remove ' + text}
          onClick={() => commit({ filter_rules: conditions.length === 1 ? null : JSON.stringify(conditions.filter((_, i) => i !== index)) })}>
          <span className="truncate">{text}</span><X size={12} aria-hidden="true" />
        </button>
      })}
      <button type="button" onClick={reset} className="log-reset">Reset filters</button>
    </div>}
    {expanded && <div id="log-filters-panel" className="log-filter-panel">
      <div className="log-groups">
        <div className="log-choices log-order" role="group" aria-label="Event order">
          <span>Time</span>
          <button type="button" aria-pressed={filters.order !== 'asc'}
            onClick={() => commit({ sort: 'timestamp', order: 'desc' })}>Newest first</button>
          <button type="button" aria-pressed={filters.order === 'asc'}
            onClick={() => commit({ sort: 'timestamp', order: 'asc' })}>Oldest first</button>
        </div>
        <ChoiceGroup field="log_type" choices={types} value={filters.log_type} update={commit} />
        <ChoiceGroup field="rule_action" choices={ACTION} value={filters.rule_action} update={commit} />
        <ChoiceGroup field="direction" choices={DIRECTION} value={filters.direction} update={commit} disabled={!!filters.vpn_only}>
          <button type="button" aria-pressed={!!filters.vpn_only}
            onClick={() => commit({ vpn_only: filters.vpn_only ? null : true, direction: null })}>VPN only</button>
        </ChoiceGroup>
      </div>
      <div className="log-fields">
        {input('rule_name', 'Rule', 'Rule name', 'Prefix with ! to exclude a rule.')}
        {input('src_port', 'Source port', 'Any', 'Individual ports or ranges. Prefix with ! to exclude.')}
        {input('dst_port', 'Destination port', 'Any', 'Individual ports or ranges. Prefix with ! to exclude.')}
        {input('country', 'Country', 'Country codes', 'Comma-separated codes. Prefix with ! to exclude.')}
        {input('asn', 'ASN', 'ASN name', 'Prefix with ! to exclude matching ASNs.')}
        {Object.keys(LOADERS).map(field =>
          <MultiSelect key={field} field={field} value={filters[field]} update={commit}
            prefetched={field === 'interface' ? prefetchedInterfaces : undefined} />)}
      </div>
    </div>}
  </>
}
