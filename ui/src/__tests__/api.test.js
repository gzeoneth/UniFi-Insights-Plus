/**
 * Tests for api.js — verify fetch call patterns and error handling.
 * buildQS is not exported, so we test it indirectly via fetchLogs.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest'
import {
  fetchLogs, fetchSavedViews, deleteSavedView,
  fetchExclusionPreview,
  fetchIPPairs,
  fetchFlowGraph,
  fetchZoneMatrix,
  fetchHostDetail,
  fetchSecuritySummary,
  fetchHealth,
  fetchStats,
  fetchStatsOverview,
  fetchStatsCharts,
  fetchStatsTables,
  enrichIP,
  getExportUrl,
  createSavedView,
  runRetentionCleanup,
  fetchRetentionCleanupStatus,
} from '../api'


beforeEach(() => {
  vi.restoreAllMocks()
})

describe('explicit view exclusion propagation', () => {
  it('preserves groups on view requests and exports without injecting them into Security or health', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, json: async () => ({}) }))
    const exclude_groups = JSON.stringify([{ conditions: [{ field: 'hostname_exact', operator: 'include', value: 'gateway.example.test' }] }])
    const params = { exclude_groups }
    await fetchLogs(params)
    await fetchExclusionPreview(params)
    await fetchStats('7d', params)
    await fetchStatsOverview('7d', params)
    await fetchStatsCharts('7d', params)
    await fetchStatsTables('7d', params)
    await fetchIPPairs(params)
    await fetchFlowGraph(params)
    await fetchZoneMatrix(params)
    await fetchHostDetail({ ip: '192.0.2.10', ...params })
    for (const [url] of fetch.mock.calls) expect(new URL(url, 'https://example.test').searchParams.get('exclude_groups')).toBe(exclude_groups)
    expect(new URL(getExportUrl(params), 'https://example.test').searchParams.get('exclude_groups')).toBe(exclude_groups)
    await fetchSecuritySummary({ time_range: '7d' })
    await fetchHealth()
    for (const [url] of fetch.mock.calls.slice(-2)) expect(new URL(url, 'https://example.test').searchParams.has('exclude_groups')).toBe(false)
  })
})


describe('fetchLogs (indirectly tests buildQS)', () => {
  it('passes cancellation to fetch without serializing it into query parameters', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, json: async () => ({ total: null }) }))
    const controller = new AbortController()
    await fetchLogs({ count_mode: 'none', pagination: 'cursor', cursor: 'opaque-token' }, { signal: controller.signal })
    expect(fetch.mock.calls[0][1].signal).toBe(controller.signal)
    const params = new URL(fetch.mock.calls[0][0], 'https://example.test').searchParams
    expect(params.get('count_mode')).toBe('none')
    expect(params.get('cursor')).toBe('opaque-token')
    expect(params.has('signal')).toBe(false)
  })
  it('calls /api/logs with query params', async () => {
    const mockData = { logs: [], total: 0 }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve(mockData),
    }))

    const result = await fetchLogs({ log_type: 'firewall', time_range: '24h' })
    expect(result).toEqual(mockData)

    const url = fetch.mock.calls[0][0]
    expect(url).toContain('/api/logs?')
    expect(url).toContain('log_type=firewall')
    expect(url).toContain('time_range=24h')
  })

  it('omits null/undefined/empty params from query string', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({}),
    }))

    await fetchLogs({ log_type: 'dns', src_ip: null, dst_ip: undefined, query: '' })

    const url = fetch.mock.calls[0][0]
    expect(url).toContain('log_type=dns')
    expect(url).not.toContain('src_ip')
    expect(url).not.toContain('dst_ip')
    expect(url).not.toContain('query')
  })

  it('throws on non-ok response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: false,
      status: 500,
      json: () => Promise.resolve({}),
    }))

    await expect(fetchLogs()).rejects.toThrow('API error: 500')
  })
})


describe('fetchHealth', () => {
  it('calls /api/health', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ status: 'ok' }),
    }))

    const result = await fetchHealth()
    expect(result.status).toBe('ok')
    expect(fetch.mock.calls[0][0]).toBe('/api/health')
  })
})


describe('fetchStats', () => {
  it('passes time_range as query param', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({}),
    }))

    await fetchStats('7d')
    expect(fetch.mock.calls[0][0]).toBe('/api/stats?time_range=7d')
  })

  it('defaults to 24h', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({}),
    }))

    await fetchStats()
    expect(fetch.mock.calls[0][0]).toBe('/api/stats?time_range=24h')
  })
})


/** Mock a non-ok response that works with apiFetch (which calls resp.json()). */
function mockErrorResponse(status) {
  return { ok: false, status, json: () => Promise.resolve({}) }
}

describe('fetchStatsOverview', () => {
  it('requests one bounded snapshot and keeps transport options out of the query', async () => {
    const snapshot = { total: 0, charts: { logs_over_time: [], traffic_by_action: [] } }
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, json: async () => snapshot }))
    const { signal } = new AbortController()
    const result = await fetchStatsOverview('1h', { include_charts: true }, { bounds: true, signal })
    expect(fetch).toHaveBeenCalledOnce()
    const [url, options] = fetch.mock.calls[0]
    const request = new URL(url, 'https://example.test')
    expect(request.pathname).toBe('/api/stats/overview')
    expect(Object.fromEntries(request.searchParams)).toEqual({ time_range: '1h', include_charts: 'true', bounds: 'true' })
    expect(options).toEqual({ credentials: 'include', signal })
    expect(result).toEqual(snapshot)
  })

  it('calls /api/stats/overview with time_range', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ total: 100 }),
    }))

    const result = await fetchStatsOverview('7d')
    expect(fetch.mock.calls[0][0]).toBe('/api/stats/overview?time_range=7d')
    expect(result.total).toBe(100)
  })

  it('defaults to 24h', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({}),
    }))

    await fetchStatsOverview()
    expect(fetch.mock.calls[0][0]).toBe('/api/stats/overview?time_range=24h')
  })

  it('throws on non-ok response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockErrorResponse(500)))

    await expect(fetchStatsOverview()).rejects.toThrow('API error: 500')
  })
})


describe('fetchStatsCharts', () => {
  it('calls /api/stats/charts with time_range', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ logs_over_time: [] }),
    }))

    const result = await fetchStatsCharts('30d')
    expect(fetch.mock.calls[0][0]).toBe('/api/stats/charts?time_range=30d')
    expect(result.logs_over_time).toEqual([])
  })

  it('defaults to 24h', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({}),
    }))

    await fetchStatsCharts()
    expect(fetch.mock.calls[0][0]).toBe('/api/stats/charts?time_range=24h')
  })

  it('throws on non-ok response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockErrorResponse(500)))

    await expect(fetchStatsCharts()).rejects.toThrow('API error: 500')
  })
})


describe('fetchStatsTables', () => {
  it('calls /api/stats/tables with time_range', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ top_dns: [] }),
    }))

    const result = await fetchStatsTables('60d')
    expect(fetch.mock.calls[0][0]).toBe('/api/stats/tables?time_range=60d')
    expect(result.top_dns).toEqual([])
  })

  it('defaults to 24h', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({}),
    }))

    await fetchStatsTables()
    expect(fetch.mock.calls[0][0]).toBe('/api/stats/tables?time_range=24h')
  })

  it('throws on non-ok response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockErrorResponse(500)))

    await expect(fetchStatsTables()).rejects.toThrow('API error: 500')
  })
})


describe('enrichIP', () => {
  it('uses POST and encodes IP', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ ip: '1.1.1.1' }),
    }))

    await enrichIP('1.1.1.1')
    const [url, opts] = fetch.mock.calls[0]
    expect(url).toBe('/api/enrich/1.1.1.1')
    expect(opts.method).toBe('POST')
  })

  it('throws with detail message on error', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: false,
      status: 429,
      json: () => Promise.resolve({ detail: 'Rate limited' }),
    }))

    await expect(enrichIP('1.1.1.1')).rejects.toThrow('Rate limited')
  })
})


describe('getExportUrl', () => {
  it('builds export URL with params', () => {
    const url = getExportUrl({ log_type: 'firewall', time_range: '7d' })
    expect(url).toContain('/api/export?')
    expect(url).toContain('log_type=firewall')
    expect(url).toContain('time_range=7d')
  })

  it('returns base URL with no params', () => {
    const url = getExportUrl()
    expect(url).toBe('/api/export?')
  })
})


describe('createSavedView', () => {
  it('sends POST with JSON body', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ id: 1 }),
    }))

    await createSavedView('My View', { log_type: 'dns' })
    const [url, opts] = fetch.mock.calls[0]
    expect(url).toBe('/api/views')
    expect(opts.method).toBe('POST')
    expect(JSON.parse(opts.body)).toEqual({ name: 'My View', filters: { log_type: 'dns' } })
  })
})


describe('runRetentionCleanup', () => {
  it('sends POST to cleanup endpoint', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ success: true, status: 'running' }),
    }))

    const result = await runRetentionCleanup()
    const [url, opts] = fetch.mock.calls[0]
    expect(url).toBe('/api/config/retention/cleanup')
    expect(opts.method).toBe('POST')
    expect(result.status).toBe('running')
  })

  it('throws on error response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockErrorResponse(409)))

    await expect(runRetentionCleanup()).rejects.toThrow()
  })
})


describe('fetchRetentionCleanupStatus', () => {
  it('calls GET on cleanup-status endpoint', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ status: 'idle' }),
    }))

    const result = await fetchRetentionCleanupStatus()
    expect(fetch.mock.calls[0][0]).toBe('/api/config/retention/cleanup-status')
    expect(result.status).toBe('idle')
  })

  it('returns complete status with counts', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ status: 'complete', deleted_so_far: 150, dns_deleted: 50, non_dns_deleted: 100 }),
    }))

    const result = await fetchRetentionCleanupStatus()
    expect(result.status).toBe('complete')
    expect(result.deleted_so_far).toBe(150)
  })
})

it('shares only concurrent saved view reads and invalidates the read on mutation', async () => {
  let release
  const response = { ok: true, json: async () => ({ views: [] }) }
  vi.stubGlobal('fetch', vi.fn().mockImplementationOnce(() => new Promise(resolve => { release = resolve }))
    .mockResolvedValue(response))
  const pending = fetchSavedViews()
  expect(fetchSavedViews()).toBe(pending)
  await deleteSavedView(5)
  await fetchSavedViews()
  release(response)
  await pending
  await fetchSavedViews()
  expect(fetch.mock.calls.map(([path]) => path)).toEqual(['/api/views', '/api/views/5', '/api/views', '/api/views'])
})
