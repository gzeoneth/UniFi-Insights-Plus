import { Activity, ArrowRight, Database, HardDrive, Radio, RefreshCw, SlidersHorizontal } from 'lucide-react'
import useSerializedPoll from '../hooks/useSerializedPoll'
import { apiFetch } from '../api'
import { collectionStatus } from '../lib/collectionStatus'

const PROVIDERS = [
  ['geoip', 'GeoIP'], ['asn', 'ASN'], ['rdns', 'Reverse DNS'],
  ['abuseipdb', 'AbuseIPDB'], ['unifi', 'UniFi controller'],
]
const LABELS = {
  ready: 'Ready', not_configured: 'Not configured', missing: 'Files missing',
  error: 'Error', pending: 'Pending', stalled: 'Worker stalled', unknown: 'Unknown',
  unavailable: 'Unavailable', stale: 'Stale', fresh: 'Fresh',
  processing: 'Processing', delayed: 'Delayed',
}
const COLORS = {
  ready: 'ops-good', fresh: 'ops-good',
  error: 'ops-bad', stalled: 'ops-bad',
  pending: 'ops-watch', missing: 'ops-watch', stale: 'ops-watch',
  delayed: 'ops-watch', processing: 'ops-active',
}
const number = value => typeof value === 'number' ? value.toLocaleString() : '—'
const age = seconds => seconds == null ? 'Not observed' : seconds < 60
  ? `${Math.floor(seconds)}s ago` : seconds < 3600 ? `${Math.floor(seconds / 60)}m ago`
    : `${Math.floor(seconds / 3600)}h ago`
function bytes(value) {
  if (!Number.isFinite(value) || value < 0) return '—'
  if (value < 1024) return Math.round(value) + ' B'
  const unit = Math.min(4, Math.floor(Math.log2(value) / 10))
  return (value / 1024 ** unit).toFixed(1) + ' ' + ['B', 'KiB', 'MiB', 'GiB', 'TiB'][unit]
}
const queueAge = seconds => seconds > 0 && seconds < 1 ? 'under 1s ago' : age(seconds)
const milliseconds = value => typeof value === 'number' && Number.isFinite(value) ? `${value.toFixed(1)} ms` : 'Unknown'
const STAGES = [
  ['parse', 'Parse packet'], ['enrich', 'Enrichment lookup'], ['spool_stage', 'Save retry batch'],
  ['spool_read', 'Read retry batch'], ['db_insert', 'Commit database batch'], ['spool_ack', 'Acknowledge retry batch'],
]
const PHASES = {
  idle: 'Idle', spool_open: 'Opening retry storage', parse_enrich: 'Parsing and enriching',
  spool_stage: 'Saving retry batch', spool_read: 'Reading retry batch',
  db_insert: 'Committing database batch', spool_ack: 'Acknowledging retry batch',
}

function Metric({ label, value, detail, state, level }) {
  return <div>
    <dt>{label}</dt>
    <dd className={COLORS[state] || ''}>{value}</dd>
    {Number.isFinite(level?.used) && level.max > 0 && <dd className="ops-track" aria-hidden="true">
      <span style={{ width: Math.max(0, Math.min(100, 100 * level.used / level.max)) + '%' }} />
    </dd>}
    {detail && <dd className="ops-note">{detail}</dd>}
  </div>
}

const FEED_STATES = {
  waiting: ['Waiting', 'ops-active'],
  healthy: ['Current', 'ops-good'],
  silent: ['No recent UDP', 'ops-watch'],
  no_firewall: ['No recent firewall logs', 'ops-watch'],
  delayed: ['Stored events delayed', 'ops-watch'],
  unknown: ['Unknown', 'muted'],
}

function feedAge(value) {
  if (!Number.isFinite(value) || value < 0) return 'Not seen'
  return value < 1 ? 'Just now' : age(value)
}

function feedGap(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return 'Not yet'
  if (seconds < 0.1) return '<0.1 s'
  return seconds < 60 ? `${seconds.toFixed(1)} s` : `${number(Math.round(seconds))} s`
}

function FeedFreshness({ feeds }) {
  if (!feeds) return null
  const configured = feeds.mode === 'configured'
  const active = configured || feeds.mode === 'all'
  const sources = active && Array.isArray(feeds.sources) ? feeds.sources.slice(0, configured ? 16 : 1) : []
  const showGap = sources.some(source => source?.max_firewall_gap_seconds !== undefined)
  return <section className="ops-panel" aria-label="Feed freshness">
    <div className="ops-split">
      <h3><Radio size={16} aria-hidden="true" />Feed freshness</h3>
      {active && <p className="ops-note">
        Alert after {number(feeds.timeout_seconds)} s · Startup grace {number(feeds.grace_seconds)} s
      </p>}
    </div>
    {sources.length ? <>
      <ul className="mt-3 divide-y divide-[var(--line)]">
        {sources.map((source, index) => {
          const slot = source?.slot
          const label = !configured ? 'All sources' : Number.isInteger(slot) && slot >= 1 && slot <= 16 ? `Gateway ${slot}` : 'Gateway'
          const [status, color] = Object.hasOwn(FEED_STATES, source?.state) ? FEED_STATES[source.state] : FEED_STATES.unknown
          return <li key={index} className="grid gap-2 sm:grid-cols-4 items-center py-2 first:pt-0">
            <div className="flex items-center justify-between gap-2 sm:block">
              <h4 className="font-semibold">{label}</h4>
              <span className={`text-xs font-medium ${color}`}>{status}</span>
            </div>
            <dl className={`sm:col-span-3 grid ${showGap ? 'grid-cols-4' : 'grid-cols-3'} gap-1 tabular-nums [&_dd]:font-semibold`}>
              <Metric label="UDP" value={feedAge(source?.packet_age_seconds)} />
              <Metric label="Firewall" value={feedAge(source?.firewall_age_seconds)} />
              <Metric label="Stored" value={feedAge(source?.stored_age_seconds)} />
              {showGap && <Metric label="Max gap" value={feedGap(source?.max_firewall_gap_seconds)} />}
            </dl>
          </li>
        })}
      </ul>
      <p className="ops-note mt-1">
        {configured && <>Gateway numbers follow the order in <code>INGEST_EXPECTED_GATEWAYS</code>. </>}
        UDP and firewall ages use arrival time. Stored age uses the latest saved firewall event time.
        {showGap && ' Max gap is the longest interval between two firewall packets since receiver startup.'}
      </p>
    </> : <p className={`mt-2 ${feeds.mode === 'invalid' ? 'ops-watch' : 'ops-note'}`}>
      {feeds.mode === 'disabled' ? 'Feed monitoring is off.' : feeds.mode === 'invalid'
        ? 'Check the expected gateways and feed timeout on the receiver.' : 'Feed status unavailable.'}
    </p>}
  </section>
}

function WriteDiagnostics({ writes, spool, delivery }) {
  const { original_bytes: original, encoded_bytes: encoded } = spool
  const hasPayload = original > 0 && Number.isFinite(encoded) && encoded >= 0 && encoded <= original
  const savings = hasPayload ? (100 * (original - encoded) / original).toFixed(1) + '%' : '—'
  const hold = delivery.effective_interval_seconds ?? delivery.flush_interval_seconds
  const mode = delivery.adaptive_enabled === true ? 'Adaptive' : delivery.adaptive_enabled === false ? 'Fixed' : null
  const extended = delivery.flush_interval_seconds > 0 && hold > delivery.flush_interval_seconds
  const limit = delivery.effective_batch_size ?? delivery.batch_size
  const hasCommits = writes.commit_count > 0
  return <section className="ops-panel ops-writes" aria-label="Write diagnostics">
    <div className="ops-split">
      <h3><HardDrive size={16} aria-hidden="true" />Write diagnostics</h3>
      <p className="ops-note">This session · {number(writes.commit_count)} commits · {number(spool.compressed_rows)} compressed rows</p>
    </div>
    <dl className="ops-strip ops-diagnostics">
      <Metric label="Mean commit time" value={hasCommits ? milliseconds(writes.commit_mean_ms) : '—'}
        detail={hasCommits ? `Last ${milliseconds(writes.commit_last_ms)} · Peak ${milliseconds(writes.commit_max_ms)}`
          : writes.commit_count === 0 ? 'Waiting for a commit' : 'Timing unavailable'} />
      <Metric label="Est. WAL per row" value={writes.wal_rows > 0 ? bytes(writes.wal_bytes_per_row) : '—'}
        detail={writes.wal_rows > 0 ? `${number(writes.wal_rows)} rows sampled` : 'No sample available'} />
      <Metric label="Retry payload saved" value={spool.compression_enabled === false ? 'Off' : savings}
        detail={spool.compression_enabled === false ? 'Stored uncompressed' : hasPayload ? `${bytes(original)} → ${bytes(encoded)}`
          : spool.compression_enabled ? 'Waiting for staged rows' : 'Compression unavailable'} />
      <Metric label="Delivery window" value={Number.isFinite(hold) ? number(hold) + ' s' : '—'}
        detail={[mode, extended && `${number(delivery.flush_interval_seconds)} s base`, limit > 0 && `${number(limit)} rows max`].filter(Boolean).join(' · ')} />
    </dl>
    <p className="ops-note">Commit time includes connection return. Write-ahead log (WAL) samples end before commit and can include concurrent writes.
      Queue compression measures payload savings. Disk writes can differ.</p>
    {writes.rollup_enabled === true && <p className="ops-insight">
      <strong>{number(writes.grouped_events)} {writes.grouped_events === 1 ? 'repeat' : 'repeats'} grouped this session.</strong>{' '}
      Each group counts as one stored row in summaries.
    </p>}
  </section>
}

const fetchDatabaseHealth = (_params, options) => apiFetch('/api/health', options)
const fetchReceiverHealth = (_params, options) => apiFetch('/api/health/ingest', options)

export default function CollectionHealth({ databasePoll, onPerformance }) {
  return databasePoll ? <ReceiverHealth databasePoll={databasePoll} onPerformance={onPerformance} />
    : <StandaloneHealth onPerformance={onPerformance} />
}

function StandaloneHealth({ onPerformance }) {
  const databasePoll = useSerializedPoll({ params: {}, fetcher: fetchDatabaseHealth, intervalMs: 60000 })
  return <ReceiverHealth databasePoll={databasePoll} onPerformance={onPerformance} />
}

function ReceiverHealth({ databasePoll, onPerformance }) {
  // PostgreSQL can be the stalled component. Its slower summary must never
  // hold up current receiver metrics or the next receiver-only refresh.
  const collectorPoll = useSerializedPoll({ params: {}, fetcher: fetchReceiverHealth, intervalMs: 10000 })
  const health = databasePoll.error ? null : databasePoll.data
  const ingestion = collectorPoll.error ? null : collectorPoll.data
  const databaseError = Boolean(databasePoll.error)
  const snapshotError = Boolean(collectorPoll.error)
  const loaded = Boolean(collectorPoll.data || collectorPoll.error)

  const stats = ingestion?.stats || {}
  const queue = ingestion?.queue || {}
  const spool = ingestion?.spool || {}
  const enrichment = ingestion?.enrichment || {}
  const collection = collectionStatus(ingestion)
  const state = snapshotError ? 'unavailable' : ingestion?.status === 'stale' ? 'stale' : collection.receiverState
  const fresh = ingestion?.status === 'fresh'
  const rates = fresh ? ingestion?.rates || {} : {}
  const rate = value => typeof value === 'number' && Number.isFinite(value) ? `${value.toFixed(1)}/s` : 'Unknown'
  const reasons = collection.activeReasons
  const parseLoss = stats.failed > 0 || stats.parse_exceptions > 0
  const timings = fresh ? ingestion?.timings || {} : {}
  const batch = fresh ? ingestion?.batch || {} : {}
  const writes = fresh ? ingestion?.writes : null
  const analytics = health?.dashboard_analytics
  const analyticsCoverage = analytics?.coverage_from ? new Date(analytics.coverage_from) : null
  const hasAnalyticsCoverage = analyticsCoverage && Number.isFinite(analyticsCoverage.getTime())
  const historyPaused = analytics?.enabled && analytics?.healthy && !analytics.complete
    && analytics.backfill_enabled === false
  const analyticsLabel = !analytics?.enabled ? 'Off' : !analytics?.healthy ? 'Using standard queries'
    : analytics.complete ? 'All retained history ready'
      : hasAnalyticsCoverage ? 'Recent history ready'
        : historyPaused ? 'Historical preparation paused' : 'Preparing history'

  return (
    <section aria-label="Collection health" className="ops-screen">
      <div className="ops-panel-title">
        <div>
          <h2>Collection health</h2>
          <p className="ops-note">{ingestion?.updated_at ? `Snapshot ${age(ingestion.age_seconds)}` : 'No receiver snapshot'}
            {' · '}Updates every 10 seconds while visible</p>
        </div>
        <button type="button" onClick={() => {
          collectorPoll.refresh()
          if (!databasePoll.loading) databasePoll.refresh()
        }} disabled={collectorPoll.loading} className="console-button">
          <RefreshCw size={15} aria-hidden="true" className={collectorPoll.loading ? 'motion-safe:animate-spin' : ''} />
          Refresh health
        </button>
      </div>
      {!loaded ? <p role="status" className="text-sm text-gray-400">Loading collection health…</p> : <>
        {(databaseError || snapshotError || !fresh) && (
          <p role="alert" className="ops-alert">
            {databaseError && 'Database health is unavailable. '}
            {snapshotError ? 'Receiver health could not be loaded.' : !fresh
              ? `Receiver snapshot is ${ingestion?.status || 'unavailable'}. Current collection cannot be confirmed.` : ''}
          </p>
        )}
        {stats.dropped > 0 && <p role="alert" className="ops-alert">
          Known collection loss this receiver session · {number(stats.dropped)} dropped rows/packets. This total does not by itself indicate that collection is currently failing.
        </p>}
        {collection.processing && !collection.attentionRequired && <p role="status" className="text-sm text-gray-400">
          Processing recent events. Some events may still be waiting for delivery.
        </p>}
        {(reasons.length > 0 || parseLoss) && <p role="alert" className="ops-alert">
          Results may be incomplete. {collection.feedAlerts.map(alert => alert.detail + ' ')}
          {reasons.includes('backlog_lag') ? 'Queued events are taking longer than expected to be written. ' : ''}
          {reasons.includes('queue_pressure') ? 'The receiver queue is nearing capacity. ' : ''}
          {reasons.includes('delivery_retry') ? 'Database delivery is retrying after a failure. ' : ''}
          {parseLoss ? 'Some packets could not be parsed and are missing from searchable events. ' : ''}
          {reasons.some(reason => ['worker_error', 'storage_error', 'worker_stalled'].includes(reason)) ? 'A collection worker or retry store needs attention. ' : ''}
          {reasons.some(reason => ['stale_snapshot', 'unavailable_snapshot'].includes(reason)) ? 'Current receiver status cannot be confirmed. ' : ''}
          An empty result does not prove that no matching traffic occurred.
        </p>}
        <dl className="ops-strip ops-panel">
          <Metric label="Receiver" value={LABELS[state] || 'Unknown'} state={state}
            detail={ingestion?.last_receive_at
              ? <span title={new Date(ingestion.last_receive_at * 1000).toLocaleString()}>Last packet received {age(ingestion.receive_age_seconds)}</span>
              : fresh ? 'No UDP packet observed this session' : 'Last packet time unavailable'} />
          <Metric label="Incoming rate" value={rate(rates.received_per_second)} detail="UDP packets received" />
          <Metric label="Write rate" value={rate(rates.inserted_per_second)} detail="Rows committed to PostgreSQL" />
          <Metric label="Current loss rate" value={rate(rates.dropped_per_second)}
            state={rates.dropped_per_second > 0 ? 'error' : undefined}
            detail={rates.window_seconds == null ? 'Sample window unknown' : `Drops over ${Math.round(rates.window_seconds)} seconds`} />
        </dl>

        {fresh && <FeedFreshness feeds={ingestion.feeds} />}

        <div className="ops-duo">
          <div className="ops-panel">
            <h3><Activity size={16} aria-hidden="true" />Delivery pipeline</h3>
            <dl className="ops-levels">
              <Metric label="Waiting in memory" value={`${number(queue.depth)} / ${number(queue.capacity)}`}
                level={{ used: queue.depth, max: queue.capacity }}
                detail={queue.depth > 0 ? `Oldest packet ${queueAge(queue.oldest_age_seconds)}` : queue.depth === 0 ? 'No packets waiting' : 'Queue depth unavailable'} />
              <Metric label="Saved for retry" value={spool.max_rows > 0 ? `${number(spool.rows)} / ${number(spool.max_rows)}` : number(spool.rows)} state={spool.failed ? 'error' : undefined}
                level={{ used: spool.bytes, max: spool.max_bytes }}
                detail={`${bytes(spool.bytes)} / ${bytes(spool.max_bytes)}${spool.compression_enabled ? ' before compression' : ''}${spool.failed ? ' · storage error' : ''}${spool.rows > 0 ? ` · oldest row ${queueAge(spool.oldest_age_seconds)}` : ''}`} />
            </dl>
            <dl className="ops-workers">
              {Object.entries({ producer: 'Packet processing worker', delivery: 'Database delivery worker' }).map(([key, label]) => {
                const worker = fresh ? ingestion?.workers?.[key] : null
                const workerState = worker?.failed ? 'error' : worker?.alive === true ? 'ready' : worker?.alive === false ? 'stalled' : 'unknown'
                return <Metric key={key} label={label} value={LABELS[workerState]} state={workerState}
                  detail={PHASES[worker?.phase] || (worker?.busy_since ? 'Working on a batch' : undefined)} />
              })}
            </dl>
          </div>

          <div className="ops-panel">
            <h3><Database size={16} aria-hidden="true" />Receiver session</h3>
            <dl className="ops-counts">
              {[
                ['received', 'Packets received'], ['inserted', 'Rows committed'],
                ['duplicates', 'Replays acknowledged'], ['filtered', 'Filtered by settings'],
                ['failed', 'Unparseable packets'], ['dropped', 'Known dropped rows/packets'],
              ].map(([key, label]) => (
                <Metric key={key} label={label} value={number(stats[key])}
                  state={['dropped', 'failed'].includes(key) && stats[key] > 0 ? 'error' : undefined} />
              ))}
            </dl>
            <p className="ops-note">Counters reset when the receiver restarts. Filtering and retries affect totals.
              UDP packets lost before reaching this process are not counted.</p>
          </div>
        </div>

        {writes && Object.values(writes).some(value => value != null) &&
          <WriteDiagnostics writes={writes} spool={spool} delivery={ingestion.delivery || {}} />}

        <div className="ops-panel ops-split">
          <div>
            <h3><SlidersHorizontal size={16} aria-hidden="true" />Database</h3>
            <p className="ops-note">{health && typeof health.total_logs === 'number' ? `Database rows · approximately ${number(health.total_logs)}`
              : databasePoll.loading ? 'Loading database summary…' : 'Database estimate unavailable'}</p>
            {analytics && <div aria-label="Dashboard acceleration" className="ops-analytics">
              <p>Dashboard acceleration · <strong>{analyticsLabel}</strong></p>
              <p className="ops-note">
                {analytics.enabled && analytics.healthy && hasAnalyticsCoverage && !analytics.complete
                  ? `History from ${analyticsCoverage.toLocaleString()} is ready. ` : ''}
                {analytics.enabled && !analytics.complete
                  ? `${number(analytics.rows_backfilled)} historical rows checked. ` : ''}
                {historyPaused ? 'Older history preparation is paused. New events continue updating analytics. ' : ''}
                Unprepared history and filters needing raw messages use standard queries with the full records.
              </p>
            </div>}
          </div>
          {onPerformance && <button type="button" className="console-button" onClick={onPerformance}>
            Inspect requests <ArrowRight size={15} aria-hidden="true" />
          </button>}
        </div>

        <details className="ops-panel">
          <summary className="text-sm text-gray-300 cursor-pointer">Collection performance details</summary>
          <p className="ops-note">Parsing and enrichment run per event. Storage and delivery timings measure batches.</p>
          <dl className="ops-strip ops-diagnostics">
            <Metric label="Staging rate" value={rate(rates.staged_per_second)} detail="Rows saved to retry storage" />
            <Metric label="Batch size" value={number(batch.size)} detail={batch.flush_interval_seconds == null ? 'Flush interval unknown' : `Flush after ${batch.flush_interval_seconds} seconds`} />
            <Metric label="Pending batch rows" value={number(batch.pending)} detail="Waiting for durable staging" />
            <Metric label="In-flight rows" value={number(batch.inflight)} detail="Currently being processed" />
          </dl>
          <dl className="ops-workers">
            <Metric label="Database batch sends" value={number(stats.delivery_attempts)}
              detail="All delivery attempts, including retries" />
            <Metric label="Retry batch sends" value={stats.retry_attempts == null ? 'Unknown' : number(stats.retry_attempts)}
              detail={stats.retry_attempts == null ? 'This snapshot does not report a separate retry count.' : 'Batches with previously failed rows'} />
          </dl>
          <dl className="ops-counts">
            <Metric label="Queue overflow" value={number(stats.queue_dropped)} />
            <Metric label="Retry storage overflow/failure" value={number(stats.spool_dropped)} />
            <Metric label="Database write failures" value={number(stats.flush_errors)} />
            <Metric label="Parser exceptions" value={number(stats.parse_exceptions)} />
          </dl>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left" aria-label="Collection stage timings">
              <thead className="text-gray-400"><tr><th className="py-2">Stage</th><th>Samples</th><th>Mean</th><th>Last</th><th>Maximum</th><th>Maximum observed</th></tr></thead>
              <tbody className="text-gray-300">{STAGES.map(([key, label]) => <tr key={key} className="border-t border-gray-800">
                <th scope="row" className="py-2 font-normal">{label}</th><td>{number(timings[key]?.count)}</td>
                <td>{milliseconds(timings[key]?.mean_ms)}</td><td>{milliseconds(timings[key]?.last_ms)}</td><td>{milliseconds(timings[key]?.max_ms)}</td>
                <td>{timings[key]?.max_at ? new Date(timings[key].max_at * 1000).toLocaleString() : 'Unknown'}</td>
              </tr>)}</tbody>
            </table>
          </div>
          {fresh && ingestion?.slow_operations?.length > 0 && <div className="mt-4">
            <h3 className="text-xs font-medium text-gray-300">Recent operations over one second</h3>
            <p className="text-xs text-gray-500 mt-1">Up to 32 recent delays. A past delay does not mean collection is currently stalled.</p>
            <ul className="text-xs text-gray-400 mt-2 space-y-1">{ingestion.slow_operations.slice(-32).reverse().map((operation, index) => (
              <li key={`${operation.finished_at}-${index}`}>
                {new Date(operation.finished_at * 1000).toLocaleString()} · {STAGES.find(([key]) => key === operation.stage)?.[1] || 'Collection operation'} · {milliseconds(operation.duration_ms)}
              </li>
            ))}</ul>
          </div>}
        </details>
        <div className="ops-panel">
          <h3>Enrichment providers</h3>
          <dl className="ops-providers">
            {PROVIDERS.map(([key, label]) => {
              const providerState = fresh ? ingestion?.providers?.[key]?.status || 'unknown' : 'unknown'
              return <Metric key={key} label={label} value={LABELS[providerState] || 'Unknown'} state={providerState} />
            })}
          </dl>
          <p className="ops-note">Based on local configuration, files and background work. Providers are not queried from this page.</p>
          <p className={enrichment.dropped > 0 ? 'ops-watch' : 'ops-note'}>
            Skipped enrichment jobs: {number(enrichment.dropped)}. This counts skipped enrichment work, not dropped log rows.
          </p>
        </div>
      </>}
    </section>
  )
}
