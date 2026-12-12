import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import Dashboard from '../components/Dashboard'
import DashboardCharts from '../components/DashboardCharts'
import DashboardRankings from '../components/DashboardRankings'
import { intervalScope } from '../lib/dashboardDrill'
import { fetchStatsOverview, fetchStatsCharts, fetchStatsTables, fetchSecuritySummary } from '../api'

vi.mock('../api', () => ({
  fetchStatsOverview: vi.fn(), fetchStatsCharts: vi.fn(), fetchStatsTables: vi.fn(),
  fetchSecuritySummary: vi.fn(), fetchSavedViews: vi.fn(),
}))

const first = '2026-01-01T10:00:00+00:00'
const cutoff = '2026-01-01T10:03:30.123456+00:00'
const second = '2026-01-01T10:05:00+00:00'
const data = {
  time_from: cutoff, bucket: '5m',
  logs_over_time: [{ period: first, count: 30 }, { period: second, count: 8 }],
  traffic_by_action: [{ period: first, allow: 20, block: 4, redirect: 1 }],
}
const scope = { time_from: cutoff, time_to: '2026-01-01T10:04:59.999999Z' }
const byName = name => screen.getByRole('button', { name })
const volumeSlider = () => screen.getByRole('slider', { name: 'Log volume by interval' })
const key = (element, value, extra = {}) => fireEvent.keyDown(element, { key: value, ...extra })
const drills = []
const record = event => drills.push(event.detail)

beforeEach(() => {
  vi.resetAllMocks()
  drills.length = 0
  window.addEventListener('drillToLogs', record)
})

afterEach(() => {
  window.removeEventListener('drillToLogs', record)
})

describe('Dashboard interval bounds', () => {
  it('clips the first bucket precisely and excludes the next bucket for each fixed width', () => {
    expect(intervalScope({ period: first }, '5m', data)).toEqual(scope)
    expect(intervalScope({ period: second }, '5m', data)).toEqual({
      time_from: second, time_to: '2026-01-01T10:09:59.999999Z',
    })
    expect(intervalScope({ period: first }, '15m', data).time_to).toBe('2026-01-01T10:14:59.999999Z')
    expect(intervalScope({ period: first }, 'hour', data).time_to).toBe('2026-01-01T10:59:59.999999Z')
  })

  it.each([
    ['day', '2026-03-08T00:00:00-05:00', '2026-03-09T00:00:00-04:00', '2026-03-09T03:59:59.999999Z'],
    ['day', '2026-11-01T00:00:00-04:00', '2026-11-02T00:00:00-05:00', '2026-11-02T04:59:59.999999Z'],
    ['week', '2026-03-02T00:00:00-05:00', '2026-03-09T00:00:00-04:00', '2026-03-09T03:59:59.999999Z'],
    ['month', '2024-02-01T00:00:00Z', '2024-03-01T00:00:00Z', '2024-02-29T23:59:59.999999Z'],
  ])('uses the server %s ending after %s across calendar and clock changes', (bucket, period, end, inclusive) => {
    expect(intervalScope({ period }, bucket, { period_ends: { [period]: end } }))
      .toEqual({ time_from: period, time_to: inclusive })
  })

  it('rejects invalid and missing bounds instead of expanding a window', () => {
    expect(intervalScope({ period: 'bad' }, 'hour', data)).toBeNull()
    expect(intervalScope({ period: first }, 'hour', { time_from: 'bad' })).toBeNull()
    expect(intervalScope({ period: first }, '5m', { time_from: second })).toBeNull()
    expect(intervalScope({ period: first }, 'day', data)).toBeNull()
    expect(intervalScope({ period: first }, 'day', { period_ends: { [first]: first } })).toBeNull()
  })
})

describe('Dashboard chart controls', () => {
  it('keeps the selected interval, tabs into its commands and scopes all four log actions', () => {
    render(<DashboardCharts data={data} timeRange="1h" />)
    const volume = volumeSlider()
    act(() => volume.focus())
    key(volume, 'Home')
    key(volume, 'Enter')
    expect(volume).toHaveFocus()
    expect(volume).toHaveAttribute('aria-valuenow', '1')
    expect(volume.getAttribute('aria-valuetext')).toContain('Logs 30')
    expect(screen.getByRole('slider', { name: 'Firewall actions by interval' })).toHaveAttribute('aria-valuenow', '1')
    key(volume, 'Tab')
    const view = byName('View 30 logs')
    expect(view).toHaveFocus()
    key(view, 'Tab', { shiftKey: true })
    expect(volume).toHaveFocus()
    for (const label of ['View 30 logs', '20 allowed', '4 blocked', '1 redirect']) fireEvent.click(byName(label))
    expect(drills).toEqual([
      { ...scope, log_type: null },
      ...['allow', 'block', 'redirect'].map(rule_action => ({ ...scope, log_type: 'firewall', rule_action })),
    ])
    key(volume, 'ArrowRight')
    key(volume, ' ')
    expect(volume).toHaveAttribute('aria-valuenow', '2')
    expect(screen.queryByText('4 blocked')).toBeNull()
    key(volume, 'Tab')
    expect(byName('View 8 logs')).toHaveFocus()
    key(byName('View 8 logs'), 'Escape')
    expect(volume).toHaveFocus()
    expect(screen.queryByRole('region', { name: 'Selected interval' })).toBeNull()
  })

  it('reveals the actions per user tap and leaves scrolling alone on background updates', () => {
    const original = HTMLElement.prototype.scrollIntoView
    const reveal = vi.fn()
    HTMLElement.prototype.scrollIntoView = reveal
    try {
      const { rerender } = render(<DashboardCharts data={data} timeRange="1h" />)
      const volume = volumeSlider()
      vi.spyOn(volume, 'getBoundingClientRect').mockReturnValue({ left: 50, width: 200 })
      fireEvent.click(volume, { clientX: 61 })
      const panel = screen.getByRole('region', { name: 'Selected interval' })
      expect(reveal).toHaveBeenCalledExactlyOnceWith({ block: 'nearest', inline: 'nearest' })
      expect(reveal.mock.contexts[0]).toBe(panel)
      rerender(<DashboardCharts data={{ ...data, logs_over_time: [{ period: first, count: 40 }] }} timeRange="1h" />)
      expect(within(panel).getByRole('button', { name: 'View 40 logs' })).toBeVisible()
      expect(reveal).toHaveBeenCalledOnce()
      fireEvent.click(volume, { clientX: 61 })
      expect(reveal).toHaveBeenCalledTimes(2)
      fireEvent.click(byName('Clear selected interval'))
      expect(volume).toHaveFocus()
      expect(panel).not.toBeInTheDocument()
    } finally {
      if (original) HTMLElement.prototype.scrollIntoView = original
      else delete HTMLElement.prototype.scrollIntoView
    }
  })

  it('does not offer an unbounded drill for missing calendar boundaries or empty gaps', () => {
    const { rerender } = render(<DashboardCharts data={{ ...data, bucket: 'day' }} timeRange="30d" />)
    key(volumeSlider(), 'Enter')
    expect(screen.getByText(/Interval boundaries unavailable/)).toBeVisible()
    expect(screen.queryByRole('button', { name: /View .* logs/ })).toBeNull()
    rerender(<DashboardCharts data={{ ...data, logs_over_time: [...data.logs_over_time,
      { period: '2026-01-01T10:15:00+00:00', count: 8 }] }} timeRange="1h" />)
    key(volumeSlider(), 'End')
    key(volumeSlider(), 'ArrowLeft')
    key(volumeSlider(), 'Enter')
    expect(screen.queryByRole('region', { name: 'Selected interval' })).toBeNull()
    expect(drills).toEqual([])
  })
})

describe('Dashboard log drill scopes', () => {
  it('uses the overview cutoff for each matching metric, type and direction', async () => {
    fetchStatsOverview.mockResolvedValue({
      time_from: cutoff, total: 38, allowed: 20, blocked: 4, threats: 1, charts: data,
      by_type: { dns: 2 }, by_direction: { inter_vlan: 5 },
    })
    fetchStatsTables.mockResolvedValue({})
    fetchSecuritySummary.mockResolvedValue({ ips_allowed: 0, top_signatures: [] })
    render(<Dashboard />)
    await screen.findByText('No ranked activity in this range')
    expect(fetchStatsOverview.mock.calls[0][1].include_charts).toBe(true)
    expect(fetchStatsOverview.mock.calls[0][2].bounds).toBe(true)
    expect(fetchStatsCharts).not.toHaveBeenCalled()
    for (const label of ['Total logs', 'Allowed', 'Blocked', 'IP reputation']) fireEvent.click(byName('View logs for ' + label))
    fireEvent.click(byName('DNS'))
    fireEvent.click(byName('Inter-VLAN'))
    const all = { time_from: cutoff, log_type: null }
    expect(drills).toEqual([
      all, { ...all, log_type: 'firewall', rule_action: 'allow' }, { ...all, rule_action: 'block' },
      { ...all, threat_min: 51 }, { ...all, log_type: 'dns' }, { ...all, direction: 'inter_vlan' },
    ])
  })

  it('preserves ranking action, direction and remote-address semantics without treating lists as single names', () => {
    const item = { count: 3 }
    render(<DashboardRankings timeRange="7d" data={{
      top_blocked_countries: [{ ...item, country: 'DE' }],
      top_allowed_countries: [{ ...item, country: 'FR' }],
      top_allowed_services: [{ ...item, service_name: 'https' }, { ...item, service_name: 'ftp,smtp' }],
      top_blocked_services: [{ ...item, service_name: 'dns' }, { ...item, service_name: '!http' }],
      top_threat_ips: [{ ...item, ip: '192.0.2.1', threat_score: 72 }],
    }} />)
    for (const label of ['Germany', 'France', 'HTTPS', 'DNS', '192.0.2.1']) fireEvent.click(byName(label))
    expect(screen.queryByRole('button', { name: 'FTP,SMTP' })).toBeNull()
    expect(screen.queryByRole('button', { name: '!HTTP' })).toBeNull()
    const all = { time_range: '7d', log_type: null }
    expect(drills).toEqual([
      { ...all, country: 'DE', rule_action: 'block' },
      { ...all, country: 'FR', rule_action: 'allow', direction: 'outbound' },
      { ...all, service: 'https', rule_action: 'allow' },
      { ...all, service: 'dns', rule_action: 'block' },
      { ...all, threat_min: 51, filter_rules: [{ field: 'remote_ip', operator: 'include', value: '192.0.2.1' }] },
    ])
  })
})
