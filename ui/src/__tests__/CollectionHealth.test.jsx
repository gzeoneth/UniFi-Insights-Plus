import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import CollectionHealth from '../components/CollectionHealth'
import { apiFetch } from '../api'

vi.mock('../api', () => ({ apiFetch: vi.fn() }))

const ingestion = {
  status: 'fresh', state: 'ready', updated_at: 1793100000, age_seconds: 1,
  receive_age_seconds: 3, last_receive_at: 1793099998,
  stats: { received: 100, inserted: 90, duplicates: 2, filtered: 3, failed: 1, dropped: 4 },
  queue: { depth: 2, capacity: 4096, oldest_age_seconds: 1 },
  spool: { rows: 5, bytes: 5120, max_bytes: 67108864 },
  providers: { geoip: { status: 'missing' }, abuseipdb: { status: 'not_configured' } },
}

beforeEach(() => vi.clearAllMocks())
afterEach(() => {
  cleanup(); vi.useRealTimers()
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
})

describe('Dashboard acceleration readiness', () => {
  it('distinguishes recent coverage from all retained history', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? ingestion : {
      dashboard_analytics: { enabled: true, healthy: true, complete: false,
        coverage_from: '2026-01-01T00:00:00Z', rows_backfilled: 1200 },
    }))
    render(<CollectionHealth />)
    const panel = await screen.findByLabelText('Dashboard acceleration')
    expect(panel).toHaveTextContent('Recent history ready')
    expect(panel).toHaveTextContent('1,200 historical rows checked')
    expect(panel).toHaveTextContent('Unprepared history and filters needing raw messages use standard queries')
    expect(panel).not.toHaveTextContent('All retained history ready')
  })

  it('reports standard queries when the optional store is unavailable', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? ingestion : {
      dashboard_analytics: { enabled: true, healthy: false, complete: false,
        status: 'unavailable', coverage_from: null, rows_backfilled: 0 },
    }))
    render(<CollectionHealth />)
    expect(await screen.findByLabelText('Dashboard acceleration')).toHaveTextContent('Using standard queries')
  })

  it('retains prepared coverage when older copying is paused', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? ingestion : {
      dashboard_analytics: { enabled: true, healthy: true, complete: false,
        backfill_enabled: false, coverage_from: '2026-01-01T00:00:00Z', rows_backfilled: 1200 },
    }))
    render(<CollectionHealth />)
    const panel = await screen.findByLabelText('Dashboard acceleration')
    expect(panel).toHaveTextContent('Recent history ready')
    expect(panel).toHaveTextContent('Older history preparation is paused')
    expect(panel).toHaveTextContent('New events continue updating analytics')
    expect(panel).not.toHaveTextContent('Using standard queries')
  })

  it('does not claim coverage when copying was paused before history preparation', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? ingestion : {
      dashboard_analytics: { enabled: true, healthy: true, complete: false,
        backfill_enabled: false, coverage_from: null, rows_backfilled: 0 },
    }))
    render(<CollectionHealth />)
    const panel = await screen.findByLabelText('Dashboard acceleration')
    expect(panel).toHaveTextContent('Historical preparation paused')
    expect(panel).not.toHaveTextContent('Recent history ready')
  })

  it('keeps complete history ready when no further copying is needed', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? ingestion : {
      dashboard_analytics: { enabled: true, healthy: true, complete: true,
        backfill_enabled: false, coverage_from: '2026-01-01T00:00:00Z', rows_backfilled: 1200 },
    }))
    render(<CollectionHealth />)
    const panel = await screen.findByLabelText('Dashboard acceleration')
    expect(panel).toHaveTextContent('All retained history ready')
    expect(panel).not.toHaveTextContent('preparation is paused')
  })

  it('does not show a readiness claim for an older server', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? ingestion : { total_logs: 10 }))
    render(<CollectionHealth />)
    await screen.findByText('Packets received')
    expect(screen.queryByLabelText('Dashboard acceleration')).toBeNull()
  })
})

describe('Feed freshness', () => {
  const sources = [
    { slot: 1, state: 'healthy', packet_age_seconds: 0.5, firewall_age_seconds: 1, stored_age_seconds: 3 },
    { slot: 2, state: 'silent', packet_age_seconds: 90, firewall_age_seconds: 120, stored_age_seconds: null },
  ]
  const feeds = { mode: 'configured', timeout_seconds: 60, grace_seconds: 120, sources }
  function respond(overrides) {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest')
      ? { ...ingestion, stats: {}, feeds, ...overrides } : {}))
  }

  it('shows arrival and event ages by slot, preserves session drops and clears alerts after recovery', async () => {
    respond({ stats: { dropped: 4 }, collection: { state: 'delayed', attention_reasons: ['feed_silent'] } })
    render(<CollectionHealth />)
    const panel = await screen.findByRole('region', { name: 'Feed freshness' })
    expect(panel).toHaveTextContent('Alert after 60 s · Startup grace 120 s')
    const [current, silent] = within(panel).getAllByRole('listitem')
    expect(current).toHaveTextContent('Gateway 1')
    expect(current).toHaveTextContent('Current')
    expect(current).toHaveTextContent('Just now')
    expect(silent).toHaveTextContent('Gateway 2')
    expect(silent).toHaveTextContent('No recent UDP')
    expect(within(silent).getAllByRole('definition').map(node => node.textContent))
      .toEqual(['1m ago', '2m ago', 'Not seen'])
    expect(screen.getByText(/Check syslog forwarding/)).toHaveAttribute('role', 'alert')
    expect(screen.getByText(/4 dropped rows/)).toBeTruthy()
    expect(apiFetch).toHaveBeenCalledTimes(2)

    respond({ feeds: { ...feeds, mode: 'all', sources: [sources[0]] } })
    fireEvent.click(screen.getByRole('button', { name: 'Refresh health' }))
    await screen.findByText('All sources')
    expect(screen.queryByText(/Check syslog forwarding/)).toBeNull()
    expect(screen.queryByText(/Gateway 1/)).toBeNull()
  })

  it.each([['disabled', 'Feed monitoring is off'], ['invalid', 'Check the expected gateways']])(
    'explains %s feed monitoring without showing old measurements', async (mode, message) => {
      respond({ feeds: { ...feeds, mode } })
      render(<CollectionHealth />)
      const panel = await screen.findByLabelText('Feed freshness')
      expect(panel).toHaveTextContent(message)
      expect(within(panel).queryByRole('listitem')).toBeNull()
    })

  it('shows completed firewall gaps without raising a new attention warning', async () => {
    respond({ feeds: { ...feeds, sources: [
      { ...sources[0], max_firewall_gap_seconds: 35.44 },
      { slot: 2, state: 'waiting', max_firewall_gap_seconds: null },
    ] } })
    render(<CollectionHealth />)
    const panel = await screen.findByLabelText('Feed freshness')
    expect(panel).toHaveTextContent('35.4 s')
    expect(panel).toHaveTextContent('Not yet')
    expect(panel).toHaveTextContent('longest interval between two firewall packets since receiver startup')
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('uses only predefined status labels and valid slot numbers', async () => {
    respond({ feeds: { ...feeds, sources: [
      { slot: 1, state: 'waiting', address: '192.0.2.1' },
      { slot: '192.0.2.2', state: 'gateway.example.test' },
    ] } })
    render(<CollectionHealth />)
    const panel = await screen.findByLabelText('Feed freshness')
    expect(panel).toHaveTextContent('Waiting')
    expect(panel).toHaveTextContent('Unknown')
    expect(panel).not.toHaveTextContent(/192\.0\.2|example\.test/)
  })

  it('hides stale feed measurements and stale diagnosis', async () => {
    respond({ status: 'stale', collection: { state: 'unknown', attention_reasons: ['stale_snapshot', 'feed_silent'] } })
    render(<CollectionHealth />)
    await screen.findByText(/Receiver snapshot is stale/)
    expect(screen.queryByLabelText('Feed freshness')).toBeNull()
    expect(screen.queryByText(/Check syslog forwarding/)).toBeNull()
  })
})

describe('CollectionHealth', () => {
  it('shows current write measurements from the existing receiver poll while PostgreSQL is unavailable', async () => {
    apiFetch.mockImplementation(url => url.endsWith('/ingest') ? Promise.resolve({
      ...ingestion,
      writes: { commit_count: 42, commit_mean_ms: 12.5, commit_last_ms: 4, commit_max_ms: 60,
        wal_bytes_per_row: 2560, wal_rows: 100, rollup_enabled: true, grouped_events: 11 },
      delivery: { adaptive_enabled: true, flush_interval_seconds: 2, effective_interval_seconds: 3, effective_batch_size: 100 },
      spool: { ...ingestion.spool, oldest_age_seconds: 0.62, compression_enabled: true,
        original_bytes: 4096, encoded_bytes: 1024, compressed_rows: 40 },
    }) : Promise.reject(new Error('offline')))
    render(<CollectionHealth />)
    const panel = await screen.findByRole('region', { name: 'Write diagnostics' })
    expect(panel).toHaveTextContent('42 commits · 40 compressed rows')
    expect(panel).toHaveTextContent('12.5 ms')
    expect(panel).toHaveTextContent('Last 4.0 ms · Peak 60.0 ms')
    expect(panel).toHaveTextContent('2.5 KiB')
    expect(panel).toHaveTextContent('100 rows sampled')
    expect(panel).toHaveTextContent('include concurrent writes')
    expect(panel).toHaveTextContent('75.0%')
    expect(panel).toHaveTextContent('4.0 KiB → 1.0 KiB')
    expect(within(panel).getByText('3 s')).toBeTruthy()
    expect(panel).toHaveTextContent('Adaptive · 2 s base · 100 rows max')
    expect(panel).toHaveTextContent('11 repeats grouped')
    expect(panel).toHaveTextContent('one stored row')
    expect(screen.getByText(/oldest row under 1s ago/)).toBeTruthy()
    expect(apiFetch).toHaveBeenCalledTimes(2)
  })

  it('distinguishes disabled compression, missing WAL samples and a measured zero', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, writes: { commit_count: 2, commit_mean_ms: 0, wal_rows: 0, wal_bytes_per_row: 0, rollup_enabled: false },
      spool: { ...ingestion.spool, compression_enabled: false }, delivery: { adaptive_enabled: false, flush_interval_seconds: 2 },
    } : {}))
    render(<CollectionHealth />)
    const panel = await screen.findByLabelText('Write diagnostics')
    expect(panel).toHaveTextContent('0.0 ms')
    expect(panel).toHaveTextContent('No sample available')
    expect(panel).toHaveTextContent('Stored uncompressed')
    expect(panel).toHaveTextContent('Fixed')
    expect(panel).not.toHaveTextContent(/0 B|grouped|NaN|Infinity/)
  })

  it.each([
    ['stale', { commit_count: 100, rollup_enabled: true }],
    ['fresh', { commit_count: null, rollup_enabled: null }],
    ['fresh', undefined],
  ])('omits stale or unavailable write metrics for %s snapshots with %o', async (status, writes) => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? { ...ingestion, status, writes } : {}))
    render(<CollectionHealth />)
    await screen.findByText('Packets received')
    expect(screen.queryByLabelText('Write diagnostics')).toBeNull()
  })

  it('shows cumulative collection loss alongside a ready receiver and separates retries from delivery attempts', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest')
      ? { ...ingestion, stats: { ...ingestion.stats, delivery_attempts: 25, retry_attempts: 3 }, enrichment: { dropped: 9 } }
      : { total_logs: 100 }))
    render(<CollectionHealth />)
    const warning = await screen.findByText(/Known collection loss this receiver session/)
    expect(warning).toHaveTextContent('4 dropped rows/packets')
    expect(warning).toHaveTextContent('does not by itself indicate that collection is currently failing')
    expect(screen.getByText('Ready')).toBeTruthy()
    expect(within(screen.getByText('Database batch sends').parentElement).getByText('25')).toBeTruthy()
    expect(within(screen.getByText('Retry batch sends').parentElement).getByText('3')).toBeTruthy()
    expect(screen.getByText(/Skipped enrichment jobs: 9/)).toHaveTextContent('not dropped log rows')
  })

  it('does not call skipped enrichment collection loss and keeps legacy retry counts unknown', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest')
      ? { ...ingestion, stats: { ...ingestion.stats, dropped: 0, delivery_attempts: 25, retry_attempts: null }, enrichment: { dropped: 7 } }
      : { total_logs: 100 }))
    render(<CollectionHealth />)
    await screen.findByText(/Skipped enrichment jobs: 7/)
    expect(screen.queryByText(/Known collection loss/)).toBeNull()
    expect(within(screen.getByText('Retry batch sends').parentElement).getByText('Unknown')).toBeTruthy()
    expect(screen.getByText(/does not report a separate retry count/)).toBeTruthy()
    expect(screen.getByText(/Results may be incomplete/)).toHaveTextContent('Some packets could not be parsed')
  })

  it('retains ingestion evidence when the database health request fails', async () => {
    apiFetch.mockImplementation(url => url.endsWith('/ingest')
      ? Promise.resolve(ingestion) : Promise.reject(new Error('database down')))
    render(<CollectionHealth />)
    await screen.findByText(/Database health is unavailable/)
    const received = screen.getByText('Packets received').parentElement
    expect(within(received).getByText('100')).toBeTruthy()
    expect(screen.getByText('Files missing')).toBeTruthy()
    expect(screen.getByText('Not configured')).toBeTruthy()
    expect(screen.getByText(/packets lost before reaching this process are not counted/)).toBeTruthy()
  })

  it('labels database counts as estimates and stale provider states as unknown', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest')
      ? { ...ingestion, status: 'stale', state: 'unknown', providers: { geoip: { status: 'ready' } } }
      : { total_logs: 12345 }))
    render(<CollectionHealth />)
    await screen.findByText(/snapshot is stale/)
    expect(screen.getByText(/approximately 12,345/)).toBeTruthy()
    expect(screen.queryByText('Ready')).toBeNull()
    const geoip = screen.getByText('GeoIP').parentElement
    expect(within(geoip).getByText('Unknown')).toBeTruthy()
  })

  it('aborts both requests when unmounted', async () => {
    apiFetch.mockImplementation(() => new Promise(() => {}))
    const { unmount } = render(<CollectionHealth />)
    const signals = apiFetch.mock.calls.map(([, options]) => options.signal)
    unmount()
    expect(signals).toHaveLength(2)
    expect(signals.every(signal => signal.aborted)).toBe(true)
  })

  it('distinguishes current rates, backlog and historical loss without implying a complete record', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, rates: { window_seconds: 60, received_per_second: 120.5, inserted_per_second: 80.5, dropped_per_second: 0 },
      spool: { ...ingestion.spool, oldest_age_seconds: 125 },
      collection: { incomplete: true, reasons: ['historical_loss', 'backlog'] },
      workers: { producer: { alive: true }, delivery: { alive: false, failed: true } },
    } : { total_logs: 100 }))
    render(<CollectionHealth />)
    await screen.findByText('120.5/s')
    expect(within(screen.getByText('Write rate').parentElement).getByText('80.5/s')).toBeTruthy()
    expect(within(screen.getByText('Current loss rate').parentElement).getByText('0.0/s')).toBeTruthy()
    expect(screen.getByText(/Results may be incomplete/)).toHaveTextContent('events are taking longer than expected to be written')
    expect(screen.getByText(/Results may be incomplete/)).toHaveTextContent('empty result does not prove')
    expect(screen.getByText(/oldest row 2m ago/)).toBeTruthy()
    expect(within(screen.getByText('Database delivery worker').parentElement).getByText('Error')).toBeTruthy()
  })

  it('keeps missing and stale rates unknown instead of showing zero throughput', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, status: 'stale', rates: { received_per_second: 100, inserted_per_second: 100, dropped_per_second: 0 },
    } : { total_logs: 100 }))
    render(<CollectionHealth />)
    await screen.findByText(/snapshot is stale/)
    for (const label of ['Incoming rate', 'Write rate', 'Current loss rate']) {
      expect(within(screen.getByText(label).parentElement).getByText('Unknown')).toBeTruthy()
    }
    expect(screen.queryByText('100.0/s')).toBeNull()
    expect(screen.queryByText('0.0/s')).toBeNull()
  })

  it.each([
    { incomplete: true, reasons: ['processing'], attention_required: false, attention_reasons: [], state: 'processing' },
    { incomplete: true, reasons: ['backlog'] },
  ])('shows ordinary batching as neutral processing with snapshot %o', async collection => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, state: 'pending', stats: { received: 100, inserted: 90, failed: 0, dropped: 0 },
      queue: { depth: 0, capacity: 4096, oldest_age_seconds: 0 },
      spool: { rows: 0, oldest_age_seconds: 0 },
      batch: { pending: 10, inflight: 5, flush_interval_seconds: 1 }, collection,
    } : {}))
    render(<CollectionHealth />)
    const message = await screen.findByText(/Processing recent events/)
    expect(message).toHaveAttribute('role', 'status')
    expect(message).not.toHaveClass('text-amber-300')
    expect(screen.queryByRole('alert')).toBeNull()
    expect(within(screen.getByText('Receiver').parentElement).getByText('Processing')).toBeTruthy()
  })

  it('keeps historical loss distinct from a current delivery problem', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, stats: { dropped: 4, failed: 0 }, queue: { depth: 0 }, spool: { rows: 0 },
      collection: { state: 'loss', attention_required: true, attention_reasons: ['historical_loss'] },
    } : {}))
    render(<CollectionHealth />)
    await screen.findByText(/Known collection loss/)
    expect(screen.queryByText(/Results may be incomplete/)).toBeNull()
    expect(screen.queryByText(/Processing recent events/)).toBeNull()
    expect(within(screen.getByText('Receiver').parentElement).getByText('Ready')).toBeTruthy()
  })

  it('shows actionable delay and failure reasons without treating them as normal processing', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, stats: { dropped: 0, failed: 0 },
      collection: { state: 'error', attention_required: true,
        attention_reasons: ['backlog_lag', 'queue_pressure', 'delivery_retry', 'worker_stalled'] },
    } : {}))
    render(<CollectionHealth />)
    const alert = await screen.findByText(/Results may be incomplete/)
    expect(alert).toHaveTextContent('taking longer than expected')
    expect(alert).toHaveTextContent('nearing capacity')
    expect(alert).toHaveTextContent('retrying after a failure')
    expect(alert).toHaveTextContent('needs attention')
    expect(screen.queryByText(/Processing recent events/)).toBeNull()
  })

  it('detects an aged partial batch from an older snapshot without a queue backlog', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, state: 'pending', stats: { dropped: 0, failed: 0 },
      queue: { depth: 0 }, spool: { rows: 0 }, batch: { pending: 2, oldest_age_seconds: 25, flush_interval_seconds: 1 },
      collection: { incomplete: true, reasons: ['backlog'] },
    } : {}))
    render(<CollectionHealth />)
    expect(await screen.findByText(/Results may be incomplete/)).toHaveTextContent('taking longer than expected')
    expect(screen.queryByText(/Processing recent events/)).toBeNull()
    expect(within(screen.getByText('Receiver').parentElement).getByText('Delayed')).toBeTruthy()
  })

  it('shows batch and stage diagnostics on demand with missing timings left unknown', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, rates: { staged_per_second: 75.5 },
      batch: { size: 50, flush_interval_seconds: 1, pending: 3, inflight: 2 },
      timings: { db_insert: { count: 4, mean_ms: 12.5, last_ms: 10, max_ms: 20 } },
    } : {}))
    render(<CollectionHealth />)
    const summary = await screen.findByText('Collection performance details')
    expect(summary.parentElement).not.toHaveAttribute('open')
    fireEvent.click(summary)
    expect(summary.parentElement).toHaveAttribute('open')
    expect(screen.getByText('75.5/s')).toBeTruthy()
    expect(within(screen.getByText('Batch size').parentElement).getByText('50')).toBeTruthy()
    expect(within(screen.getByText('In-flight rows').parentElement).getByText('2')).toBeTruthy()
    const commit = screen.getByRole('row', { name: /Commit database batch/ })
    expect(commit).toHaveTextContent('12.5 ms')
    expect(commit).toHaveTextContent('10.0 ms')
    expect(commit).toHaveTextContent('20.0 ms')
    expect(screen.getByRole('row', { name: /Parse packet/ })).toHaveTextContent('Unknown')
  })

  it('shows the active storage phase and dates completed slow operations', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('/ingest') ? {
      ...ingestion, workers: { delivery: { alive: true, phase: 'spool_ack', busy_since: 1793099998 } },
      timings: { spool_ack: { count: 2, mean_ms: 750, last_ms: 250, max_ms: 1250, max_at: 1793099990 } },
      slow_operations: [{ stage: 'spool_ack', finished_at: 1793099990, duration_ms: 1250 }],
    } : {}))
    render(<CollectionHealth />)
    await screen.findByText('Acknowledging retry batch')
    fireEvent.click(screen.getByText('Collection performance details'))
    expect(screen.getByRole('row', { name: /Acknowledge retry batch/ })).toHaveTextContent(
      new Date(1793099990000).toLocaleString())
    expect(screen.getByText('Recent operations over one second')).toBeTruthy()
    expect(screen.getByText(/past delay does not mean collection is currently stalled/)).toBeTruthy()
    expect(screen.getByRole('listitem')).toHaveTextContent('1250.0 ms')
  })

  it('serializes a requested refresh behind slow health calls and stops polling while hidden', async () => {
    vi.useFakeTimers()
    const completions = []
    apiFetch.mockImplementation(url => new Promise(resolve => completions.push(() => resolve(url.endsWith('/ingest') ? ingestion : {}))))
    render(<CollectionHealth />)
    await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
    expect(apiFetch).toHaveBeenCalledTimes(2)
    expect(screen.getByText('Refresh health')).toBeDisabled()
    await act(async () => completions.forEach(done => done()))
    Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' })
    fireEvent(document, new Event('visibilitychange'))
    await act(async () => { await vi.advanceTimersByTimeAsync(30000) })
    expect(apiFetch).toHaveBeenCalledTimes(2)
  })

  it('keeps showing and refreshing receiver metrics while database health is pending', async () => {
    vi.useFakeTimers()
    apiFetch.mockImplementation(url => url.endsWith('/ingest')
      ? Promise.resolve({ ...ingestion, workers: { delivery: { alive: true, phase: 'spool_ack' } } })
      : new Promise(() => {}))
    render(<CollectionHealth />)
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(screen.getByText('Acknowledging retry batch')).toBeTruthy()
    expect(screen.getByText('Refresh health')).not.toBeDisabled()
    await act(async () => { await vi.advanceTimersByTimeAsync(10000) })
    expect(apiFetch.mock.calls.filter(([url]) => url.endsWith('/ingest'))).toHaveLength(2)
    expect(apiFetch.mock.calls.filter(([url]) => url === '/api/health')).toHaveLength(1)
    fireEvent.click(screen.getByText('Refresh health'))
    await act(async () => { await vi.advanceTimersByTimeAsync(0) })
    expect(apiFetch.mock.calls.filter(([url]) => url.endsWith('/ingest'))).toHaveLength(3)
    expect(apiFetch.mock.calls.filter(([url]) => url === '/api/health')).toHaveLength(1)
  })
})
