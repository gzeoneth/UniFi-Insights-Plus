import { memo, useMemo } from 'react'
import { showLogs } from '../lib/dashboardDrill'
import { ArrowUpRight, Ban, CheckCircle2, FileText, RefreshCw, ShieldAlert } from 'lucide-react'
import { useExclusionProfile, ExclusionCounts } from './ExclusionProfiles'
import { formatNumber } from '../utils'
import useDashboardTier from '../hooks/useDashboardTier'
import useDashboardFetchers from '../hooks/useDashboardFetchers'
import { SecuritySummaryContent } from './SecuritySummary'
import useTimeRange from '../hooks/useTimeRange'
import DashboardCharts from './DashboardCharts'
import DashboardRankings from './DashboardRankings'
import './Dashboard.css'

const METRICS = [
  ['total', 'Total logs', FileText, 'var(--accent)', 'All log types', {}],
  ['allowed', 'Allowed', CheckCircle2, 'var(--dash-allowed)', 'Firewall events', { log_type: 'firewall', rule_action: 'allow' }],
  ['blocked', 'Blocked', Ban, 'var(--dash-blocked)', 'Across log types', { rule_action: 'block' }],
  ['threats', 'IP reputation', ShieldAlert, 'var(--dash-redirect)', 'AbuseIPDB score > 50', { threat_min: 51 }],
]
const TYPES = { firewall: 'Firewall', dns: 'DNS', dhcp: 'DHCP', wifi: 'Wi-Fi', ids: 'IDS', system: 'System' }
const DIRECTIONS = { inbound: 'Inbound', outbound: 'Outbound', inter_vlan: 'Inter-VLAN', nat: 'NAT', local: 'Local', vpn: 'VPN' }
const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' })

function Tier({ title, state, placeholder, children }) {
  const failed = state.status === 'error' || state.status === 'stale'
  return <>
    {failed && (
      <div role="alert" className="dash-card flex items-center gap-3 text-sm">
        <span>{state.data ? `${title} may be out of date. Refresh failed.` : `Could not load ${title.toLowerCase()}.`}</span>
        <button type="button" className="dash-link" onClick={state.refresh} disabled={state.refreshing}>
          {state.refreshing ? 'Retrying…' : 'Retry'}
        </button>
      </div>
    )}
    {state.data ? children : !failed && (
      <div role="status" className={`dash-skeleton dash-${placeholder}`}>
        <span className="sr-only">Loading {title.toLowerCase()}…</span>
        {Array.from({ length: placeholder === 'metrics' ? 4 : placeholder === 'pair' ? 2 : 1 }, (_, i) => (
          <div key={i} className="dash-card motion-safe:animate-pulse"><div /><div /></div>
        ))}
      </div>
    )}
  </>
}

const Metrics = memo(function Metrics({ data, filtered, scope }) {
  return <>
    {filtered && <ExclusionCounts counts={data.view_counts} />}
    <dl className="dash-metrics">
      {METRICS.map(([key, title, Icon, color, hint, filters]) => (
        <div className="dash-card dash-action" key={key}>
          <dt className="flex items-center justify-between gap-1">
            <button type="button" aria-label={'View logs for ' + title} onClick={() => showLogs({ ...scope, ...filters })}>
              {title}<ArrowUpRight size={13} aria-hidden="true" />
            </button>
            <Icon size={17} aria-hidden="true" color={color} />
          </dt>
          <dd>
            <div className="dash-value">{formatNumber(data[key])}</div>
            <span className="dash-note">{key === 'total' && filtered ? 'Visible after exclusions' : hint}</span>
          </dd>
        </div>
      ))}
    </dl>
  </>
})

const Breakdown = memo(function Breakdown({ title, counts, labels, field, scope }) {
  const items = Object.entries(counts || {}).sort((a, b) => b[1] - a[1])
  const total = items.reduce((sum, [, n]) => sum + n, 0)
  return (
    <section className="dash-card">
      <h2 className="dash-title mb-3">{title}</h2>
      {total ? (
        <dl className="dash-breakdown">
          {items.map(([key, count]) => (
            <div key={key}>
              <dt className="truncate">{Object.hasOwn(labels, key) ? (
                <button className="dash-link" onClick={() => showLogs({ ...scope, [field]: key })}>{labels[key]}</button>
              ) : key}</dt>
              <dd className="contents">
                <span className="dash-track" aria-hidden="true"><span style={{ width: `${count * 100 / total}%` }} /></span>
                <span className="text-right font-medium">{formatNumber(count)}</span>
              </dd>
            </div>
          ))}
        </dl>
      ) : <p className="dash-empty">No {title.toLowerCase()} recorded in this range</p>}
    </section>
  )
})

export default function Dashboard({ maxFilterDays, active = true }) {
  const { excludeGroups } = useExclusionProfile()
  const [timeRange, setTimeRange, visibleRanges] = useTimeRange(maxFilterDays)
  const fetchers = useDashboardFetchers()
  // Queue misses in display order. Each cache hit can render immediately,
  // including lower sections while an earlier request is still running.
  const overview = useDashboardTier('overview', timeRange, excludeGroups, fetchers.overview, { ready: active })
  const cutoff = overview.data?.time_from
  const scope = useMemo(() => cutoff ? { time_from: cutoff } : { time_range: timeRange }, [cutoff, timeRange])
  const charts = useDashboardTier('charts', timeRange, excludeGroups, fetchers.charts, { ready: active })
  const security = useDashboardTier('security', timeRange, null, fetchers.security, { ready: active, cache: false })
  const tables = useDashboardTier('tables', timeRange, excludeGroups, fetchers.tables, { ready: active })
  const tiers = [overview, charts, security, tables]
  const busy = tiers.some(tier => tier.refreshing || tier.loading)
  const oldest = Math.min(...tiers.map(tier => tier.fetchedAt || Infinity))

  return (
    <div className="dashboard overflow-auto h-full">
      <div className="dash-body">
        <div className="dash-toolbar">
          <div className="flex items-baseline gap-x-3 flex-wrap">
            <h1 className="text-xl font-semibold tracking-tight">Network overview</h1>
            <span className="dash-note" aria-live="polite">
              {busy ? 'Updating…' : Number.isFinite(oldest) && (
                <time dateTime={new Date(oldest).toISOString()} title="Oldest displayed response · refreshes every 10 minutes">
                  Updated {clock.format(oldest)}
                </time>
              )}
            </span>
          </div>
          <div className="dash-controls">
            <div className="dash-ranges" role="group" aria-label="Time range">
              {visibleRanges.map(range => (
                <button key={range} type="button" aria-pressed={range === timeRange}
                  onClick={() => setTimeRange(range)}>{range}</button>
              ))}
            </div>
            <button type="button" disabled={busy} aria-label="Refresh dashboard" title="Refresh dashboard"
              className="dash-refresh" onClick={() => tiers.forEach(tier => tier.refresh())}>
              <RefreshCw aria-hidden="true" size={15} className={busy ? 'motion-safe:animate-spin' : ''} />
            </button>
          </div>
        </div>
        <Tier title="Overview" state={overview} placeholder="metrics">
          <Metrics data={overview.data} scope={scope} filtered={!!excludeGroups} />
        </Tier>
        <Tier title="Charts" state={charts} placeholder="pair">
          <DashboardCharts key={timeRange} data={charts.data} timeRange={timeRange} />
        </Tier>
        <Tier title="Security events" state={security} placeholder="security">
          <SecuritySummaryContent data={security.data} filtered={!!excludeGroups} />
        </Tier>
        {overview.data && (
          <div className="dash-pair">
            <Breakdown title="Log types" counts={overview.data.by_type} labels={TYPES} field="log_type" scope={scope} />
            <Breakdown title="Traffic directions" counts={overview.data.by_direction} labels={DIRECTIONS} field="direction" scope={scope} />
          </div>
        )}
        <Tier title="Rankings" state={tables} placeholder="pair">
          <DashboardRankings data={tables.data} timeRange={timeRange} />
        </Tier>
      </div>
    </div>
  )
}
