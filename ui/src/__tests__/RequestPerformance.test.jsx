import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Operations from '../components/Operations'
import { apiFetch } from '../api'
import {
  beginMeasurement, clearRequestTimings, getRequestTimings, getTimingSummary,
  subscribeRequestTimings, TIMING_LIMIT,
} from '../lib/requestTimings'

vi.mock('../api', async original => ({ ...await original(), apiFetch: vi.fn() }))

const request = { panel: 'performance' }

function record(path, elapsed, timing, status = 200) {
  const now = vi.spyOn(performance, 'now')
  now.mockReturnValueOnce(100).mockReturnValueOnce(100 + elapsed)
  beginMeasurement(path)({ status, headers: { get: () => timing } })
  now.mockRestore()
}

beforeEach(() => {
  clearRequestTimings()
  vi.clearAllMocks()
})
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  vi.unstubAllGlobals()
  clearRequestTimings()
})

describe('local request measurements', () => {
  it('records response headers once through the real API client and ignores failed transport', async () => {
    const { fetchLogs } = await vi.importActual('../api')
    const timing = new Headers({ 'Server-Timing': 'headers;dur=25.10,query;dur=14.050,pool_wait;dur=1.234' })
    const json = vi.fn(() => {
      expect(getRequestTimings()).toHaveLength(1)
      return { data: [] }
    })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce({ ok: true, status: 200, headers: timing, json })
      .mockRejectedValueOnce(new DOMException('Request cancelled', 'AbortError')))
    await expect(fetchLogs({ search: 'example.test' })).resolves.toEqual({ data: [] })
    await expect(fetchLogs()).rejects.toMatchObject({ name: 'AbortError' })
    expect(fetch).toHaveBeenCalledTimes(2)
    expect(getRequestTimings()).toHaveLength(1)
    expect(getRequestTimings()[0]).toMatchObject({
      category: 'Log stream', stages: { headers: 25.1, query: 14.05, pool_wait: 1.234 },
    })
  })

  it('keeps numeric stages and a fixed label, never URLs, IDs, filter values or header descriptions', () => {
    const storage = vi.spyOn(Storage.prototype, 'setItem')
    record('/api/logs/913827?filter_rules=private.example.test', 63,
      'headers;dur=62.87,query;dur=33.1,auth;dur=0.00,other;dur=9, note;desc="Sample name"')
    const [entry] = getRequestTimings()
    expect(entry).toEqual({
      id: expect.any(Number), recordedAt: expect.any(Number), category: 'Event details', elapsed: 63, status: 200,
      stages: { headers: 62.87, query: 33.1, auth: 0 },
    })
    expect(storage).not.toHaveBeenCalled()
  })

  it('rejects unlisted paths, sign-in calls, health polls, unauthorized responses and malformed durations', () => {
    for (const url of ['/api/tokens', '/api/settings/unifi', '/api/health', '/api/health/ingest',
      '/api/auth/me', '/api/logs/name', '/api/logs/12/extra', 'https://example.test/api/logs', null]) {
      beginMeasurement(url)({ status: 200 })
    }
    beginMeasurement('/api/logs')({ status: 401 })
    expect(getRequestTimings()).toEqual([])
    record('/api/stats/overview', 125, 'query;dur=-1,auth;dur=1e10,headers;dur=Infinity,db_setup;dur=NaN')
    expect(getRequestTimings()[0].stages).toEqual({})
  })

  it('keeps a bounded newest-first history and ignores in-flight requests after reset', () => {
    const listener = vi.fn()
    const unsubscribe = subscribeRequestTimings(listener)
    const old = beginMeasurement('/api/logs')
    for (let n = 0; n <= TIMING_LIMIT; n++) record('/api/logs', n)
    expect(getRequestTimings()).toHaveLength(TIMING_LIMIT)
    expect(getRequestTimings()[0].elapsed).toBe(TIMING_LIMIT)
    expect(getRequestTimings().at(-1).elapsed).toBe(1)
    expect(getTimingSummary()).toEqual({
      median: (TIMING_LIMIT + 1) / 2, slowest: TIMING_LIMIT, errors: 0, count: TIMING_LIMIT,
    })
    unsubscribe()
    clearRequestTimings()
    old({ status: 200 })
    expect(listener).toHaveBeenCalledTimes(TIMING_LIMIT + 1)
    expect(getTimingSummary()).toEqual({ median: null, slowest: null, errors: 0, count: 0 })
  })
})

describe('Operations', () => {
  it('opens directly without polling, stays current, inspects slow requests, filters and clears entries', () => {
    render(<Operations sectionRequest={request} />)
    expect(screen.getByText('No requests recorded yet')).toBeVisible()
    expect(screen.getByRole('button', { name: 'Clear history' })).toBeDisabled()
    act(() => {
      record('/api/stats/tables', 1840,
        'handler;dur=1600,db_hold;dur=1350,query;dur=1200,pool_wait;dur=0.04,stats_addresses;dur=953.55,stats_validation;dur=3.35')
      record('/api/logs?search=example', 70, '', 503)
      record('/api/flows/graph', 350)
    })
    expect(screen.getByText('Median').nextElementSibling).toHaveTextContent('350 ms')
    expect(screen.getByText('HTTP errors').nextElementSibling).toHaveTextContent('1')
    const detail = within(screen.getByRole('region', { name: 'Request timing details' }))
    expect(detail.getByText(/No server timings/)).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Slowest' }))
    expect(detail.getByText('Rankings')).toBeVisible()
    expect(detail.getByText('Request handler').nextElementSibling).toHaveTextContent('1.60 s')
    expect(detail.getByText('Connection held').nextElementSibling).toHaveTextContent('1.35 s')
    expect(detail.getByText('SQL and fetch').nextElementSibling).toHaveTextContent('1.20 s')
    expect(detail.getByText('Address rankings').nextElementSibling).toHaveTextContent('954 ms')
    expect(detail.getByText('Connection wait').nextElementSibling).toHaveTextContent('<0.1 ms')
    fireEvent.click(screen.getByRole('button', { name: /Log stream/ }))
    expect(detail.getByText(/HTTP 503/)).toBeVisible()
    fireEvent.change(screen.getByLabelText('Filter by request'), { target: { value: 'Flow graph' } })
    expect(screen.getByText('Requests').nextElementSibling).toHaveTextContent('1')
    expect(screen.getByText('HTTP errors').nextElementSibling).toHaveTextContent('0')
    fireEvent.click(screen.getByRole('button', { name: 'Clear history' }))
    expect(screen.getByText('No requests recorded yet')).toBeVisible()
    expect(getRequestTimings()).toEqual([])
    expect(apiFetch).not.toHaveBeenCalled()
  })

  it('preserves unsaved retention changes through section commands and header health requests', async () => {
    apiFetch.mockImplementation(url => Promise.resolve(url.endsWith('policy') ? {
      policy: { type_days: {}, enabled: false, archive_directory: '', archive_max_bytes: 1073741824 },
    } : { status: 'fresh', state: 'ready' }))
    const db = { data: { status: 'ok', total_logs: 42 } }
    const { rerender } = render(<Operations sectionRequest={{ panel: 'retention' }} databasePoll={db} />)
    const input = await screen.findByLabelText('dns retention days')
    fireEvent.change(input, { target: { value: '123' } })
    rerender(<Operations sectionRequest={request} databasePoll={db} />)
    expect(screen.getByText('No requests recorded yet')).toBeVisible()
    expect(apiFetch).toHaveBeenCalledOnce()
    rerender(<Operations sectionRequest={request} healthRequest={1} databasePoll={db} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Inspect requests' }))
    expect(screen.getByText('No requests recorded yet')).toBeVisible()
    fireEvent.click(screen.getByRole('button', { name: 'Retention' }))
    expect(screen.getByLabelText('dns retention days')).toHaveValue(123)
    expect(apiFetch).toHaveBeenCalledTimes(2)
  })
})
