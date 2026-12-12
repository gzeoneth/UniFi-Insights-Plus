import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import Dashboard from '../components/Dashboard'
import { readCache, writeCache } from '../lib/sessionCache'
import DashboardCharts from '../components/DashboardCharts'
import { ExclusionProfileProvider, EXCLUSION_SELECTION_KEY } from '../components/ExclusionProfiles'
import { fetchStatsOverview, fetchStatsCharts, fetchSecuritySummary, fetchStatsTables, fetchSavedViews } from '../api'

vi.mock('../api', () => ({
  fetchStatsOverview: vi.fn(), fetchStatsCharts: vi.fn(), fetchSecuritySummary: vi.fn(),
  fetchStatsTables: vi.fn(), fetchSavedViews: vi.fn(),
}))

const first = '2026-06-01T02:00:00Z'
const last = '2026-06-01T02:10:00Z'
const charts = {
  time_from: first, bucket: '5m',
  logs_over_time: [{ period: first, count: 22 }, { period: last, count: 8 }],
  traffic_by_action: [{ period: first, allow: 7, block: 2, redirect: 1 }],
}
const overview = {
  charts, time_from: first,
  total: 30, allowed: 7, blocked: 2, threats: 1, by_type: { firewall: 10, dns: 20 },
  by_direction: { outbound: 9, inbound: 1 }, view_counts: { total: 31, visible: 30, hidden: 1 },
}
const tables = {
  top_allowed_destinations: [{ ip: '192.0.2.50', count: 4, country: 'DE' }],
  top_blocked_internal_ips: [{ ip: '198.51.100.100', count: 2, device_name: 'Example' }],
  top_dns: Array.from({ length: 10 }, (_, i) => ({ dns_query: `name-${i}.example.test`, count: 10 - i })),
}
beforeEach(() => {
  sessionStorage.clear()
  localStorage.clear()
  vi.resetAllMocks()
  fetchStatsOverview.mockResolvedValue(overview)
  fetchStatsTables.mockResolvedValue(tables)
  fetchSecuritySummary.mockResolvedValue({ ips_allowed: 0, top_signatures: [] })
  fetchSavedViews.mockResolvedValue({ views: [] })
})

describe('Dashboard', () => {
  it('loads the independent security scope in the same queue and bypasses traffic caches on manual refresh', async () => {
    const groups = [{ conditions: [{ field: 'hostname_exact', operator: 'include', value: 'example.test' }] }]
    localStorage.setItem(EXCLUSION_SELECTION_KEY, JSON.stringify({ name: 'Test', groups }))
    let finishSecurity
    fetchSecuritySummary.mockImplementationOnce(() => new Promise(resolve => { finishSecurity = resolve }))
    render(<ExclusionProfileProvider><Dashboard /></ExclusionProfileProvider>)
    await screen.findByText('1 hidden by profile', { exact: false })
    await waitFor(() => expect(fetchSecuritySummary).toHaveBeenCalledOnce())
    expect(fetchStatsCharts).not.toHaveBeenCalled()
    expect(screen.getByRole('slider', { name: 'Log volume by interval' })).toBeInTheDocument()
    expect(fetchStatsTables).not.toHaveBeenCalled()
    expect(fetchSecuritySummary.mock.calls[0][0]).toEqual({ time_range: '24h' })
    await act(async () => finishSecurity({ ips_blocked: 3, top_signatures: [] }))
    await screen.findByText('192.0.2.50')
    expect(fetchStatsOverview.mock.calls[0][1]).toEqual({ exclude_groups: JSON.stringify(groups), include_charts: true })
    expect(fetchStatsOverview.mock.calls[0][2].bounds).toBe(true)
    expect(fetchStatsTables.mock.calls[0][1]).toEqual({ exclude_groups: JSON.stringify(groups) })
    expect(screen.getByText('Includes events hidden by the traffic profile')).toBeInTheDocument()
    expect(screen.queryByText('name-9.example.test')).toBeNull()
    fireEvent.click(screen.getByText('Top 10'))
    expect(screen.getByText('name-9.example.test')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh dashboard' }))
    await waitFor(() => expect(fetchStatsTables).toHaveBeenCalledTimes(2))
    expect(fetchStatsOverview).toHaveBeenCalledTimes(2)
    expect(fetchStatsOverview.mock.calls[1][1]).toEqual(fetchStatsOverview.mock.calls[0][1])
    expect(fetchStatsCharts).not.toHaveBeenCalled()
    expect(fetchSecuritySummary).toHaveBeenCalledTimes(2)
  })

  it('keeps the range selector usable during loading and ignores late results', async () => {
    let resolveOld
    fetchStatsOverview.mockImplementationOnce(() => new Promise(resolve => { resolveOld = resolve }))
    render(<Dashboard maxFilterDays={1} />)
    await waitFor(() => expect(fetchStatsOverview).toHaveBeenCalledOnce())
    fireEvent.click(screen.getByRole('button', { name: '1h' }))
    expect(screen.getByRole('button', { name: '1h' })).toHaveAttribute('aria-pressed', 'true')
    expect(fetchStatsOverview.mock.calls[0][2].signal.aborted).toBe(true)
    await act(async () => resolveOld({
      ...overview, total: 589, charts: { ...charts, logs_over_time: [{ period: first, count: 589 }] },
    }))
    await screen.findByText('192.0.2.50')
    expect(screen.queryByText('589')).toBeNull()
    expect(screen.getByRole('slider', { name: 'Log volume by interval' })).toHaveAttribute('aria-valuemax', '3')
    expect(fetchStatsOverview).toHaveBeenCalledTimes(2)
    expect(fetchStatsOverview.mock.calls[1][0]).toBe('1h')
    expect(fetchStatsCharts).not.toHaveBeenCalled()
    expect(readCache('dashboard', 'traffic:24h:')).toBeNull()
    expect(fetchSecuritySummary.mock.calls[0][0].time_range).toBe('1h')
  })

  it('lets a failed section recover without reloading other sections', async () => {
    fetchStatsOverview.mockRejectedValueOnce(new Error('offline'))
    render(<Dashboard />)
    await screen.findByText('192.0.2.50')
    expect(screen.getByRole('alert')).toHaveTextContent('Could not load overview and charts')
    expect(screen.queryByRole('slider')).toBeNull()
    expect(screen.queryByRole('button', { name: 'View logs for Total logs' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    await screen.findByRole('slider', { name: 'Log volume by interval' })
    expect(fetchStatsOverview).toHaveBeenCalledTimes(2)
    expect(fetchStatsCharts).not.toHaveBeenCalled()
    expect(fetchStatsTables).toHaveBeenCalledOnce()
    expect(fetchSecuritySummary).toHaveBeenCalledOnce()
  })

  it('ignores legacy split cache entries and restores the entire snapshot on revisit', async () => {
    writeCache('dashboard', 'overview:24h:', { total: 888 })
    writeCache('dashboard', 'charts:24h:', { ...charts, logs_over_time: [] })
    const { unmount } = render(<Dashboard />)
    await screen.findByText('192.0.2.50')
    expect(fetchStatsOverview).toHaveBeenCalledOnce()
    expect(readCache('dashboard', 'traffic:24h:')).toEqual(overview)
    unmount()
    render(<Dashboard />)
    await screen.findByRole('slider', { name: 'Log volume by interval' })
    expect(screen.queryByText('888')).toBeNull()
    expect(screen.getByText('30', { selector: '.dash-value' })).toBeVisible()
    expect(fetchStatsOverview).toHaveBeenCalledOnce()
    expect(fetchStatsCharts).not.toHaveBeenCalled()
  })

  it('keeps the visible snapshot during refresh and accepts a new empty range as one update', async () => {
    render(<Dashboard />)
    await screen.findByText('192.0.2.50')
    const refresh = screen.getByRole('button', { name: 'Refresh dashboard' })
    const volume = screen.getByRole('slider', { name: 'Log volume by interval' })
    let finish
    fetchStatsOverview.mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    fireEvent.click(refresh)
    await waitFor(() => expect(fetchStatsOverview).toHaveBeenCalledTimes(2))
    expect(refresh).toBeDisabled()
    expect(screen.getByText('30', { selector: '.dash-value' })).toBeVisible()
    expect(volume).toBeVisible()
    expect(screen.queryByRole('alert')).toBeNull()
    await act(async () => finish({
      time_from: last, total: 0, allowed: 0, blocked: 0, threats: 0, by_type: {}, by_direction: {},
      charts: { time_from: last, bucket: '5m', logs_over_time: [], traffic_by_action: [] },
    }))
    expect(screen.getByText('No logs in this range')).toBeVisible()
    expect(screen.getAllByText('0', { selector: '.dash-value' })).toHaveLength(4)
    expect(screen.queryByRole('slider')).toBeNull()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(refresh).toBeEnabled()
  })

  it.each([
    ['incomplete', { ...overview, charts: undefined }],
    ['different cutoffs', { ...overview, charts: { ...charts, time_from: last } }],
    ['inconsistent total', { ...overview, total: 31 }],
  ])('retains both metrics and charts if a refresh returns %s data', async (_, invalid) => {
    const volume = () => screen.getByRole('slider', { name: 'Log volume by interval' })
    render(<Dashboard />)
    await screen.findByText('192.0.2.50')
    fetchStatsOverview.mockResolvedValueOnce(invalid)
    fireEvent.click(screen.getByRole('button', { name: 'Refresh dashboard' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Overview and charts may be out of date')
    expect(screen.getByText('30', { selector: '.dash-value' })).toBeVisible()
    expect(volume().getAttribute('aria-valuetext')).toContain('Logs 8')
    expect(readCache('dashboard', 'traffic:24h:')).toBeNull()
    fetchStatsOverview.mockResolvedValueOnce({
      ...overview, total: 44, charts: { ...charts, logs_over_time: [{ period: first, count: 44 }] },
    })
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('44', { selector: '.dash-value' })).toBeVisible()
    expect(volume().getAttribute('aria-valuetext')).toContain('Logs 44')
    expect(screen.queryByRole('alert')).toBeNull()
    expect(fetchStatsOverview).toHaveBeenCalledTimes(3)
    expect(fetchStatsCharts).not.toHaveBeenCalled()
    expect(fetchStatsTables).toHaveBeenCalledTimes(2)
  })

  it('drills from ranked addresses with the correct endpoint, action and time range', async () => {
    localStorage.setItem('unifi-log-insight:time-range', '7d')
    render(<Dashboard />)
    const received = []
    const record = e => received.push(e.detail)
    window.addEventListener('drillToLogs', record)
    try {
      fireEvent.click(await screen.findByText('192.0.2.50'))
      fireEvent.click(screen.getByText('Example'))
      expect(received).toEqual([
        { dst_ip: '192.0.2.50', rule_action: 'allow', time_range: '7d' },
        { src_ip: '198.51.100.100', rule_action: 'block', time_range: '7d' },
      ])
    } finally {
      window.removeEventListener('drillToLogs', record)
    }
  })
})

describe('Dashboard charts', () => {
  it('aligns missing intervals, reports action shares and supports keyboard exploration', () => {
    render(<DashboardCharts data={charts} timeRange="1h" />)
    const volume = screen.getByRole('slider', { name: 'Log volume by interval' })
    const actions = screen.getByRole('slider', { name: 'Firewall actions by interval' })
    expect(volume).toHaveAttribute('aria-valuemax', '3')
    expect(actions).toHaveAttribute('aria-valuemax', '3')
    expect(volume.getAttribute('aria-valuetext')).toContain('Logs 8')
    expect(actions.getAttribute('aria-valuetext')).toContain('Allowed 0')
    fireEvent.keyDown(actions, { key: 'ArrowLeft' })
    expect(actions).toHaveAttribute('aria-valuetext', 'No logs reported for this interval')
    fireEvent.keyDown(actions, { key: 'Home' })
    expect(actions.getAttribute('aria-valuetext')).toContain('Allowed 7, Blocked 2, Redirect 1')
    expect(screen.getByText('(70%)')).toBeInTheDocument()
    fireEvent.keyDown(actions, { key: 'Escape' })
    expect(screen.queryByText('(70%)')).toBeNull()
  })

  it('isolates and restores a single action without another query', () => {
    render(<DashboardCharts data={charts} timeRange="1h" />)
    const blocked = screen.getByRole('button', { name: 'Blocked' })
    fireEvent.click(blocked)
    expect(blocked).toHaveAttribute('aria-pressed', 'true')
    const isolated = screen.getByRole('slider', { name: 'Blocked by interval' })
    fireEvent.keyDown(isolated, { key: 'Home' })
    expect(isolated.getAttribute('aria-valuetext')).toContain('Blocked 2')
    expect(isolated.getAttribute('aria-valuetext')).not.toContain('Allowed')
    fireEvent.click(blocked)
    expect(screen.getByRole('slider', { name: 'Firewall actions by interval' })).toBeInTheDocument()
    expect(fetchStatsCharts).not.toHaveBeenCalled()
  })

  it('displays single legacy buckets and distinguishes empty results from errors', () => {
    const { rerender } = render(<DashboardCharts data={{ logs_per_hour: [{ period: first, count: 1 }] }} timeRange="6h" />)
    expect(screen.getByRole('slider').getAttribute('aria-valuetext')).toContain('Logs 1')
    rerender(<DashboardCharts data={{ logs_over_time: [], traffic_by_action: [] }} timeRange="6h" />)
    expect(screen.getByText('No logs in this range')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.queryByRole('slider')).toBeNull()
  })
})
