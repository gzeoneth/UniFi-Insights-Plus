import { ArrowLeft, ArrowUp, Columns3, Download, RefreshCw, Sigma } from 'lucide-react'
import LogEventDialog, { ComparisonDialog } from './LogEventDialog'
import { MAX_PINS, PinTray, sameEvent } from './EventPins'
import './logStream.css'
import { useExclusionProfile, ExclusionCounts } from './ExclusionProfiles'
import { useState, useEffect, useCallback, useRef, useMemo } from 'react'
import { fetchLogs, fetchLog, getExportUrl, fetchLogCountsByType } from '../api'
import { readPreference, writePreference, readTimeRange, writeTimeRange } from '../lib/preferences'
import FilterBar from './FilterBar'
import FieldFilters, { isValidFilterRules } from './FieldFilters'
import LogTable from './LogTable'
import Pagination from './Pagination'
import { LOG_PRESETS, buildLogPresetFilters } from '../lib/logPresets'
import useSerializedPoll from '../hooks/useSerializedPoll'
import { LOG_PAGE_SIZE_KEY, logPageSize } from '../lib/pageSizes'
import { flowDrillScope } from '../lib/flowDrillScope'

const DRILL_TABS = { 'flow-view': 'Flow View', dashboard: 'Dashboard', 'threat-map': 'Threat Map', operations: 'Operations' }

const DEFAULT_FILTERS = {
  time_range: '24h',
  filter_rules: null,
  log_type: null,
  rule_action: null,
  direction: null,
  ip: null,
  src_ip: null,
  dst_ip: null,
  rule_name: null,
  search: null,
  service: null,
  country: null,
  asn: null,
  dst_port: null,
  src_port: null,
  protocol: null,
  interface: null,
  vpn_only: null,
  threat_min: null,
  time_from: null,
  time_to: null,
  page: 1,
  per_page: 50,
  sort: 'timestamp',
  order: 'desc',
}

const STORAGE_KEY = 'unifi-log-insight:log-types'
const ACTION_STORAGE_KEY = 'unifi-log-insight:rule-action'
const DIRECTION_STORAGE_KEY = 'unifi-log-insight:direction'
const COLUMNS_STORAGE_KEY = 'unifi-log-insight:hidden-columns'
const FILTERS_STORAGE_KEY = 'unifi-log-insight:log-filters:v1'
const REFRESH_STORAGE_KEY = 'unifi-log-insight:log-auto-refresh'
const DNS_VIEW_CONTROLS = new Set(['log_type', 'time_range', 'time_from', 'time_to', 'page', 'per_page', 'sort', 'order'])

const TOGGLEABLE_COLUMNS = [
  { key: 'country', label: 'Country' },
  { key: 'asn', label: 'ASN' },
  { key: 'proto', label: 'Protocol' },
  { key: 'rule', label: 'Rule / Info' },
  { key: 'threat', label: 'AbuseIPDB' },
  { key: 'categories', label: 'Categories' },
]

const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value)
const isText = value => typeof value === 'string' && value.length <= 4096
const SORT_FIELDS = new Set(['timestamp', 'log_type', 'src_ip', 'dst_ip', 'src_port', 'dst_port',
  'protocol', 'service_name', 'direction', 'rule_action', 'rule_name', 'geo_country',
  'threat_score', 'hostname', 'created_at'])
const TEXT_FILTERS = ['log_type', 'rule_action', 'direction', 'ip', 'src_ip', 'dst_ip',
  'rule_name', 'search', 'service', 'country', 'asn', 'dst_port', 'src_port', 'protocol', 'interface']

// Only applied query preferences belong here. Response data and frozen cursors
// must never survive a reload and masquerade as current results.
function filterSnapshot(value) {
  const result = {}
  for (const key of TEXT_FILTERS) {
    if (value[key] == null || isText(value[key])) result[key] = value[key] ?? null
    else if (['dst_port', 'src_port'].includes(key) && Number.isInteger(value[key])) result[key] = String(value[key])
  }
  if (value.vpn_only == null || typeof value.vpn_only === 'boolean') result.vpn_only = value.vpn_only ?? null
  if (value.threat_min == null || (Number.isInteger(value.threat_min) && value.threat_min >= 0 && value.threat_min <= 100)) result.threat_min = value.threat_min ?? null
  if (SORT_FIELDS.has(value.sort)) result.sort = value.sort
  if (['asc', 'desc'].includes(value.order)) result.order = value.order
  result.per_page = logPageSize(value.per_page)
  for (const key of ['time_from', 'time_to']) {
    if (typeof value[key] === 'string' && value[key].length <= 64 && Number.isFinite(Date.parse(value[key]))) result[key] = value[key]
  }
  if (result.time_from && result.time_to && Date.parse(result.time_from) > Date.parse(result.time_to)) {
    delete result.time_from; delete result.time_to
  }
  // The API gives explicit dates priority, including legacy saved views that
  // also contain a relative range. Preserve that scope when restoring them.
  if (result.time_from || result.time_to) result.time_range = null
  try {
    const rules = typeof value.filter_rules === 'string' ? JSON.parse(value.filter_rules) : value.filter_rules
    if (isValidFilterRules(rules)) {
      result.filter_rules = rules.length ? JSON.stringify(rules.map(({ field, operator, value }) => ({ field, operator, ...(value == null ? {} : { value }) }))) : null
    }
  } catch { /* Invalid stored filters do not prevent the page from opening. */ }
  return result
}

function restoreFilters() {
  const restored = { ...DEFAULT_FILTERS, time_range: readTimeRange() }
  const saved = readPreference(FILTERS_STORAGE_KEY, null, isRecord)
  if (saved) return { ...restored, ...filterSnapshot(saved) }
  restored.per_page = logPageSize(readPreference(LOG_PAGE_SIZE_KEY, 50, value => typeof value === 'number' || typeof value === 'string'))
  for (const [field, key] of [['log_type', STORAGE_KEY], ['rule_action', ACTION_STORAGE_KEY], ['direction', DIRECTION_STORAGE_KEY]]) {
    restored[field] = readPreference(key, null, value => value === null || isText(value))
  }
  return restored
}

function fromDrill(drill, previous) {
  return {
    ...DEFAULT_FILTERS,
    ...flowDrillScope(drill),
    time_range: (drill.time_from || drill.time_to) ? null : (drill.time_range || previous.time_range || readTimeRange()),
    time_from: drill.time_from || null,
    time_to: drill.time_to || null,
    per_page: previous.per_page,
    sort: previous.sort,
    order: previous.order,
  }
}

export default function LogStream({ version, latestRelease, maxFilterDays, drillFilters, drillSource, onDrillConsumed, onDrillKept,
  focusSearch, onSearchFocused, interfaces: prefetchedInterfaces, onPauseChange, uiSettings }) {
  const { excludeGroups, openDraft, setShowAll } = useExclusionProfile()
  const [initial] = useState(restoreFilters)
  const [autoRefresh, setAutoRefresh] = useState(() => readPreference(REFRESH_STORAGE_KEY, true, value => typeof value === 'boolean'))
  const [drillContext, setDrillContext] = useState(() => drillFilters ? { source: drillSource, previous: initial, autoRefresh } : null)
  const [filters, setFilters] = useState(() => drillFilters ? fromDrill(drillFilters, initial) : initial)
  const [pins, setPins] = useState([])
  const [comparing, setComparing] = useState(false)
  const togglePin = useCallback(({ id, timestamp }) => {
    setPins(current => {
      if (current.some(pin => sameEvent(pin, { id, timestamp }))) return current.filter(pin => pin.id !== id)
      const other = current.filter(pin => pin.id !== id)
      return other.length < MAX_PINS ? [...other, { id, timestamp }] : current
    })
  }, [])
  const [expandedId, setExpandedId] = useState(null)
  const [detail, setDetail] = useState(null)
  const [detailRequest, setDetailRequest] = useState(0)
  const [hiddenColumns, setHiddenColumns] = useState(() => new Set(readPreference(COLUMNS_STORAGE_KEY, [], value => Array.isArray(value)
    && value.every(key => TOGGLEABLE_COLUMNS.some(column => column.key === key)))))
  const [showColumnsMenu, setShowColumnsMenu] = useState(false)
  const columnsMenuRef = useRef(null)
  const scrollRef = useRef(null)
  const [showScrollTop, setShowScrollTop] = useState(false)
  const [navigation, setNavigation] = useState(null)

  // Derive hidden log types: processing disabled AND confirmed zero records in DB
  // null = unknown (fetch pending/failed) — keep badges visible until confirmed zero
  const [logTypeCounts, setLogTypeCounts] = useState(null)
  const wifiDisabled = uiSettings?.wifi_processing_enabled === false
  const systemDisabled = uiSettings?.system_processing_enabled === false
  useEffect(() => {
    if (!wifiDisabled && !systemDisabled) { setLogTypeCounts(null); return }
    let current = true
    fetchLogCountsByType().then(counts => {
      if (current) setLogTypeCounts(counts)
    }).catch(() => { if (current) setLogTypeCounts(null) })
    return () => { current = false }
  }, [wifiDisabled, systemDisabled])
  const hiddenLogTypes = useMemo(() => {
    const hidden = new Set()
    if (!logTypeCounts) return hidden // unknown → keep all visible
    if (wifiDisabled && logTypeCounts.wifi === 0) hidden.add('wifi')
    if (systemDisabled && logTypeCounts.system === 0) hidden.add('system')
    return hidden
  }, [wifiDisabled, systemDisabled, logTypeCounts])

  // A temporary view never overwrites the previous search. Preserve it
  // through nested drills as well as the source-specific return button.
  useEffect(() => {
    if (!drillFilters) return
    setExpandedId(null)
    setComparing(false)
    setNavigation(null)
    setDrillContext(current => ({
      source: drillSource,
      previous: current?.previous || filters,
      autoRefresh: current?.autoRefresh ?? autoRefresh,
    }))
    setFilters(prev => fromDrill(drillFilters, prev))
    onDrillConsumed?.()
  }, [drillFilters]) // eslint-disable-line react-hooks/exhaustive-deps

  const clearDrill = () => {
    setNavigation(null)
    setFilters(drillContext.previous)
    setAutoRefresh(drillContext.autoRefresh)
    setDrillContext(null)
    window.dispatchEvent(new Event('returnFromDrill'))
  }

  useEffect(() => {
    if (drillContext) return
    writePreference(FILTERS_STORAGE_KEY, filterSnapshot(filters))
    writePreference(LOG_PAGE_SIZE_KEY, filters.per_page)
    if (filters.time_range) writeTimeRange(filters.time_range)
  }, [filters, drillContext])
  useEffect(() => {
    if (!drillContext) writePreference(REFRESH_STORAGE_KEY, autoRefresh)
  }, [autoRefresh, drillContext])

  // Persist hidden columns to localStorage
  const toggleColumn = (key) => {
    setHiddenColumns(prev => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      writePreference(COLUMNS_STORAGE_KEY, [...next])
      return next
    })
  }

  // Close columns menu on click outside
  useEffect(() => {
    if (!showColumnsMenu) return
    const handler = (e) => {
      if (columnsMenuRef.current && !columnsMenuRef.current.contains(e.target)) {
        setShowColumnsMenu(false)
      }
    }
    const onKeyDown = event => {
      if (event.key === 'Escape') {
        setShowColumnsMenu(false)
        columnsMenuRef.current?.querySelector('button')?.focus()
      }
    }
    document.addEventListener('mousedown', handler)
    document.addEventListener('keydown', onKeyDown)
    return () => {
      document.removeEventListener('mousedown', handler)
      document.removeEventListener('keydown', onKeyDown)
    }
  }, [showColumnsMenu])

  const scopeKey = useMemo(() => JSON.stringify({ ...filters, page: undefined, exclude_groups: excludeGroups }), [filters, excludeGroups])
  const page = navigation?.scopeKey === scopeKey ? navigation.page : 1
  const cursor = navigation?.scopeKey === scopeKey ? navigation.cursor : null
  const cursorHistory = useRef({ scopeKey: null, pages: [] })
  const cursorMode = !filters.sort || filters.sort === 'timestamp'
  const elapsed = !!filters.time_to && Date.parse(filters.time_to) < Date.now()
  const isRefreshing = autoRefresh && !elapsed && !comparing && expandedId === null && page === 1 && !cursor
  const params = { ...filters, page, sort: filters.sort || 'timestamp', order: filters.order || 'desc', exclude_groups: excludeGroups, count_mode: 'none', projection: 'table',
    pagination: cursorMode ? 'cursor' : 'offset', cursor: cursorMode ? cursor : null }
  const poll = useSerializedPoll({ params, fetcher: fetchLogs, enabled: isRefreshing })
  const data = poll.data || { data: [], total: null, pages: null, view_counts: null }
  const loading = poll.loading
  const lastUpdate = poll.data && poll.loadedAt
  const loadError = poll.error
    ? (poll.error.status === 400 ? poll.error.message : 'Could not load events for the current filters. Refresh to try again.') : ''
  const showDnsHelp = Boolean(poll.data) && !loading && !loadError && page === 1 && data.data.length === 0
    && filters.log_type === 'dns' && !excludeGroups
    && !Object.entries(filters).some(([key, value]) => !DNS_VIEW_CONTROLS.has(key) && value != null && value !== '' && value !== false)

  useEffect(() => {
    if (!poll.data) return
    if (cursorHistory.current.scopeKey !== scopeKey || (page === 1 && !cursor)) {
      cursorHistory.current = { scopeKey, pages: [] }
    }
    cursorHistory.current.pages[page] = poll.data.page_cursor || cursor
    cursorHistory.current.pages[page + 1] = poll.data.next_cursor
  }, [poll.data, scopeKey, page, cursor])

  useEffect(() => { onPauseChange?.(!isRefreshing || !poll.visible) }, [isRefreshing, poll.visible, onPauseChange])

  const refreshLatest = () => {
    scrollRef.current?.scrollTo?.({ top: 0 })
    setExpandedId(null)
    if (page !== 1 || cursor) setNavigation(null)
    else poll.refresh()
  }

  // Table responses omit raw messages and enrichment. Only display the
  // matching full detail response, even if the previous event arrives late.
  useEffect(() => {
    setDetail(null)
    if (expandedId === null) return
    const controller = new AbortController()
    fetchLog(expandedId, { signal: controller.signal })
      .then(data => {
        if (controller.signal.aborted) return
        setDetail(data?.id === expandedId ? { id: expandedId, data } : { id: expandedId, error: true })
      })
      .catch(error => {
        if (!controller.signal.aborted) setDetail({ id: expandedId, error: true, removed: error?.status === 404 })
      })
    return () => controller.abort()
  }, [expandedId, detailRequest])

  const handleToggleExpand = useCallback(id => setExpandedId(current => current === id ? null : id), [])
  const handleHideAllow = useCallback(row => openDraft(row, filters), [openDraft, filters])

  // Show scroll-to-top button when scrolled down
  useEffect(() => {
    const el = scrollRef.current
    if (!el) return
    const handleScroll = () => setShowScrollTop(el.scrollTop > 300)
    el.addEventListener('scroll', handleScroll, { passive: true })
    return () => el.removeEventListener('scroll', handleScroll)
  }, [])

  useEffect(() => {
    setExpandedId(null)
    setNavigation(null)
  }, [excludeGroups])
  useEffect(() => { scrollRef.current?.scrollTo?.({ top: 0 }) }, [scopeKey, page])

  const handleFilterChange = useCallback(newFilters => {
    setExpandedId(null)
    setNavigation(null)
    setFilters({ ...DEFAULT_FILTERS, ...newFilters, page: 1 })
  }, [])

  const handleSort = useCallback(() => {
    handleFilterChange({ ...filters, sort: 'timestamp', order: filters.order === 'asc' ? 'desc' : 'asc' })
  }, [filters, handleFilterChange])

  const handlePageChange = (page) => {
    setExpandedId(null)
    const nextCursor = cursorHistory.current.scopeKey === scopeKey ? cursorHistory.current.pages[page] : null
    if (cursorMode && !nextCursor) return
    setNavigation({ scopeKey, page, cursor: nextCursor })
  }

  const handlePerPageChange = (size) => {
    setExpandedId(null)
    setNavigation(null)
    setFilters(prev => ({ ...prev, per_page: logPageSize(size), page: 1 }))
    scrollRef.current?.scrollTo?.({ top: 0 })
  }

  const handlePresetSelect = preset => {
    const next = buildLogPresetFilters(preset, filters, DEFAULT_FILTERS)
    if (preset.bypassProfile) setShowAll?.(true)
    handleFilterChange(next)
    return next
  }

  const live = isRefreshing && poll.visible
  const menuColumns = TOGGLEABLE_COLUMNS.filter(col => !(col.key === 'asn' && uiSettings?.ui_ip_subline === 'asn_or_abuse'))
  const visibleColumns = menuColumns.filter(col => !hiddenColumns.has(col.key)).length

  return (
    <div className="log-stream">
      <div className="log-toolbar">
        <h1>Log stream</h1>
        <button type="button" className="log-live" aria-pressed={live} disabled={elapsed}
          title={elapsed ? 'This range has ended. Use Refresh to check for late events.'
            : live ? 'Pause automatic updates' : 'Resume automatic updates on the latest page'}
          onClick={() => {
            if (cursor || page > 1) { setNavigation(null); setAutoRefresh(true) }
            else setAutoRefresh(value => !value)
          }}>
          <i />{elapsed ? 'Fixed range' : live ? 'Live' : 'Paused'}
        </button>
        <div className="log-timings">
          {!live && <span>{elapsed ? 'Refresh for late events' : 'Automatic requests stopped'}</span>}
          {lastUpdate && <span>Updated {lastUpdate.toLocaleTimeString('en-GB')}</span>}
          {data.timings?.query_ms != null && <span title="Database query time">
            Page {Math.round(data.timings.query_ms)} ms{data.timings.count_ms != null ? ' · count ' + Math.round(data.timings.count_ms) + ' ms' : ''}
          </span>}
        </div>
        <div className="log-tools">
          <button type="button" className="log-tool" aria-label="Refresh" title="Refresh latest events" onClick={refreshLatest} disabled={loading}>
            <RefreshCw size={15} aria-hidden="true" /><span>Refresh</span>
          </button>
          <div className="relative" ref={columnsMenuRef}>
            <button type="button" className="log-tool" aria-label="Columns" title="Choose visible columns"
              aria-expanded={showColumnsMenu} onClick={() => setShowColumnsMenu(v => !v)}>
              <Columns3 size={15} aria-hidden="true" /><span>Columns{visibleColumns < menuColumns.length ? ' (' + visibleColumns + '/' + menuColumns.length + ')' : ''}</span>
            </button>
            {showColumnsMenu && <div className="log-columns" role="group" aria-label="Visible columns">
              {menuColumns.map(col => <label key={col.key}>
                <input type="checkbox" checked={!hiddenColumns.has(col.key)} onChange={() => toggleColumn(col.key)} className="ui-checkbox" />
                {col.label}
              </label>)}
              <button type="button" className="log-tool" onClick={() => setShowColumnsMenu(false)}>Done</button>
            </div>}
          </div>
          <button type="button" className="log-tool" disabled={loading} aria-label="Count matching events"
            onClick={() => {
              setAutoRefresh(false)
              poll.refresh({ count_mode: 'exact', cursor: data.page_cursor || cursor })
            }}
            title="Pause updates and count all matching events. This can take longer than loading a page.">
            <Sigma size={15} aria-hidden="true" /><span>Count events</span>
          </button>
          <a className="log-tool log-primary" aria-label="Export CSV" title="Export CSV"
            href={getExportUrl({ ...filters, exclude_groups: excludeGroups })}>
            <Download size={15} aria-hidden="true" /><span>Export CSV</span>
          </a>
        </div>
      </div>
      <div className="log-card">
        <div className="log-filters">
          {drillContext && <div className="log-drill">
            <button type="button" onClick={clearDrill}>
              <ArrowLeft size={15} aria-hidden="true" />
              {DRILL_TABS[drillContext.source] ? 'Back to ' + DRILL_TABS[drillContext.source] : 'Restore previous search'}
            </button>
            <span>Temporary filters</span>
            <button type="button" onClick={() => { setDrillContext(null); onDrillKept?.() }}>Keep filters</button>
          </div>}
          <FilterBar filters={filters} onChange={handleFilterChange} maxFilterDays={maxFilterDays} prefetchedInterfaces={prefetchedInterfaces}
            hiddenLogTypes={drillContext ? undefined : hiddenLogTypes} focusSearch={focusSearch} onSearchFocused={onSearchFocused} />
          <FieldFilters compact temporary={!!drillContext} filters={filters} onChange={handleFilterChange} presets={LOG_PRESETS} onPresetSelect={handlePresetSelect} profileApplied={!!excludeGroups} />
          {!loading && <ExclusionCounts counts={data.view_counts} unknown={Boolean(excludeGroups)} />}
        </div>
        {loadError && <div className="log-alert" role="alert">
          <p>{loadError}</p>
          {data.data.length > 0 && <span>Showing the last successful update.</span>}
          <button type="button" className="log-tool" onClick={poll.retry}>Retry</button>
        </div>}

        {/* Log table */}
        <div className="flex-1 min-h-0 relative overflow-hidden">
          <div className="log-scroller" ref={scrollRef}>
            {showDnsHelp ? <aside aria-label="DNS logging help" className="mx-4 my-3 rounded border border-gray-700 px-3 py-2 text-xs text-gray-400">
              <p>No parsed DNS query records match this time window. Firewall flows on port 53 do not contain the queried domain names.</p>
              <p className="mt-1">Gateway DNS flow logging alone does not confirm DNS query logging or export. Check the time range and the resolver's query-log settings. A resolver query-log integration may be needed.{' '}
                <a className="text-teal-400 underline hover:text-teal-300" href="https://github.com/gzeoneth/UniFi-Insights-Plus/blob/gzeon/insights-improvements/docs/dns-logging.md" target="_blank" rel="noreferrer">DNS logging guide</a>
              </p>
            </aside> :
            <LogTable pins={pins} onPin={togglePin} onHideAllow={handleHideAllow} logs={data.data} loading={loading} failed={!!loadError}
              expandedId={expandedId} onToggleExpand={handleToggleExpand} hiddenColumns={hiddenColumns}
              uiSettings={uiSettings} scrollRef={scrollRef} sort={filters.sort} order={filters.order} onSort={handleSort} />}
          </div>
          {showScrollTop && !loading && <button type="button" className="log-tool log-top" aria-label="Scroll to top"
            onClick={() => scrollRef.current?.scrollTo({ top: 0, behavior: 'smooth' })}>
            <ArrowUp size={17} aria-hidden="true" />
          </button>}
        </div>

        {pins.length > 0 && <PinTray pins={pins} onToggle={togglePin} onClear={() => setPins([])}
          onCompare={() => setComparing(true)} />}

        {/* Pagination */}
        <Pagination
          page={page}
          pages={data.pages}
          total={data.total}
          rowCount={data.data.length}
          hasMore={data.has_more ?? (data.pages != null && page < data.pages)}
          cursorMode={cursorMode}
          loading={loading}
          failed={!!loadError && !poll.data}
          perPage={filters.per_page}
          onPerPageChange={handlePerPageChange}
          onChange={handlePageChange}
          version={version}
          latestRelease={latestRelease}
        />
      </div>
      {comparing && <ComparisonDialog pins={pins} onClose={() => setComparing(false)} onRemove={pin => {
        if (pins.length <= 2) setComparing(false)
        togglePin(pin)
      }} />}
      {expandedId != null && <LogEventDialog pins={pins} onPin={togglePin} rows={data.data} selectedId={expandedId} detail={detail}
        onSelect={setExpandedId} onRetry={() => setDetailRequest(value => value + 1)} hiddenColumns={hiddenColumns} />}
    </div>
  )
}
