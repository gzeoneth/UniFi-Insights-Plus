import { StrictMode } from 'react'
import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import FilterBar from '../components/FilterBar'
import LogStream from '../components/LogStream'
import { ExclusionProfileProvider, EXCLUSION_SELECTION_KEY } from '../components/ExclusionProfiles'
import { fetchInterfaces, fetchLog, fetchLogs, fetchProtocols, fetchServices, getExportUrl } from '../api'

vi.mock('../api', () => ({
  fetchLogs: vi.fn(), fetchLog: vi.fn(), fetchSavedViews: async () => ({ views: [] }),
  fetchServices: vi.fn(), fetchProtocols: vi.fn(), fetchInterfaces: vi.fn(), getExportUrl: vi.fn(),
}))

const row = id => ({
  id, log_type: 'dns', src_ip: '192.0.2.5', dst_ip: '198.51.100.12', timestamp: '2026-02-01T00:00:00Z',
  dns_query: 'host-' + id + '.example.test', dst_port: 53, protocol: 'udp',
})

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
  sessionStorage.clear()
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
  fetchLogs.mockResolvedValue({ data: [row(1), row(2)], has_more: false })
  getExportUrl.mockReturnValue('/api/export')
  fetchProtocols.mockResolvedValue({ protocols: ['TCP', 'UDP'] })
  fetchServices.mockResolvedValue({ services: ['https', 'dns'] })
  fetchInterfaces.mockResolvedValue({ interfaces: [{ name: 'br0' }] })
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('Log Stream query controls', () => {
  it('identifies grouped permits and shows one representative message with both timestamps', async () => {
    const record = { ...row(1), log_type: 'firewall', rule_action: 'allow', dns_query: null,
      occurrence_count: 12, last_seen_at: '2026-02-01T00:00:00.739Z' }
    fetchLogs.mockResolvedValueOnce({ data: [record, row(2)], has_more: false })
    fetchLog.mockResolvedValueOnce({ ...record, raw_log: 'Example firewall permit' })
    render(<LogStream />)
    const button = await screen.findByRole('button', { name: 'View event 1, 12 grouped events' })
    expect(button.closest('tr')).toHaveTextContent('×12')
    expect(screen.getByRole('button', { name: 'View event 2' }).closest('tr')).not.toHaveTextContent('grouped')
    expect(fetchLog).not.toHaveBeenCalled()
    fireEvent.click(button)
    const panel = await screen.findByRole('region', { name: 'Grouped events' })
    expect(panel).toHaveTextContent('12 events grouped into one row')
    expect([...panel.querySelectorAll('time')].map(t => t.dateTime)).toEqual([record.timestamp, record.last_seen_at])
    expect(panel).toHaveTextContent('.739')
    expect(screen.getByText('Representative raw log')).toBeTruthy()
    expect(screen.getByText('Example firewall permit')).toBeTruthy()
  })

  it('keeps open-ended metric drills live and precise when inspecting the calendar', async () => {
    const cutoff = '2026-01-10T11:30:25.123456Z'
    render(<LogStream drillSource="dashboard" drillFilters={{ time_from: cutoff, log_type: null }} />)
    await screen.findByText('host-1.example.test')
    expect(screen.getByText(/^Since /)).toHaveAttribute('title', cutoff)
    fireEvent.click(screen.getByLabelText('Custom date range'))
    expect(screen.getByLabelText('Through now')).toBeChecked()
    expect(screen.getByLabelText('To')).toBeDisabled()
    fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
    expect(fetchLogs).toHaveBeenCalledOnce()
    expect(getExportUrl.mock.lastCall[0]).toMatchObject({ time_from: cutoff, time_to: null, time_range: null })
    fireEvent.click(screen.getByLabelText('Custom date range'))
    fireEvent.click(screen.getByLabelText('Through now'))
    expect(screen.getByLabelText('To')).toBeEnabled()
    fireEvent.click(screen.getByRole('button', { name: 'Close calendar' }))
  })

  it('selects the requested input without clearing or re-fetching the active search', async () => {
    const previous = { ip: '192.0.2.42', search: 'test.example' }
    localStorage.setItem('unifi-log-insight:log-filters:v1', JSON.stringify(previous))
    const focused = vi.fn()
    const view = render(<LogStream focusSearch={{ field: 'search' }} onSearchFocused={focused} />)
    await screen.findByText('host-1.example.test')
    const search = screen.getByLabelText('Search raw log')
    expect(search).toHaveFocus()
    expect([search.selectionStart, search.selectionEnd]).toEqual([0, previous.search.length])
    view.rerender(<LogStream focusSearch={{ field: 'ip' }} onSearchFocused={focused} />)
    expect(screen.getByLabelText('IP address or subnet')).toHaveFocus()
    expect(search).toHaveValue(previous.search)
    expect(focused).toHaveBeenCalledTimes(2)
    expect(fetchLogs).toHaveBeenCalledOnce()
    expect(fetchLogs.mock.lastCall[0]).toMatchObject(previous)
  })

  it('applies profile exclusions to a temporary scope and restores the selected view after edits', async () => {
    const groups = [{ conditions: [{ field: 'service', operator: 'include', value: 'example' }] }]
    localStorage.setItem(EXCLUSION_SELECTION_KEY, JSON.stringify({ name: 'Example profile', groups }))
    const viewKey = 'unifi-log-insight:log-view-selection'
    const app = drill => <ExclusionProfileProvider><LogStream drillSource="quick" drillFilters={drill} /></ExclusionProfileProvider>
    const view = render(app())
    await screen.findByText('host-1.example.test')
    const selection = screen.getByLabelText('Log view')
    fireEvent.change(selection, { target: { value: 'builtin:dns' } })
    await waitFor(() => expect(fetchLogs.mock.lastCall[0].log_type).toBe('dns'))
    const saved = localStorage.getItem(viewKey)
    const rule = { field: 'remote_ip', operator: 'include', value: '198.51.100.5' }
    const drill = {
      log_type: null, direction: 'inter_vlan', rule_action: 'block', threat_min: 51,
      filter_rules: [rule, { field: 'interface_in', operator: 'missing' }],
    }
    view.rerender(app(drill))
    await waitFor(() => expect(fetchLogs.mock.lastCall[0]).toMatchObject({
      ...drill, filter_rules: JSON.stringify(drill.filter_rules), exclude_groups: JSON.stringify(groups),
    }))
    expect(screen.getByRole('button', { name: 'Remove Action · Block' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Remove Direction · Inter-VLAN' })).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Remove Inbound interface is missing' }))
    await waitFor(() => expect(fetchLogs.mock.lastCall[0]).toMatchObject({
      filter_rules: JSON.stringify([rule]), threat_min: 51, exclude_groups: JSON.stringify(groups),
    }))
    fireEvent.change(selection, { target: { value: 'builtin:blocks' } })
    await waitFor(() => expect(fetchLogs.mock.lastCall[0].log_type).toBe('firewall'))
    expect(localStorage.getItem(viewKey)).toBe(saved)
    fireEvent.click(screen.getByRole('button', { name: 'Restore previous search' }))
    await waitFor(() => expect(fetchLogs.mock.lastCall[0]).toMatchObject({
      log_type: 'dns', direction: null, rule_action: null, threat_min: null, exclude_groups: JSON.stringify(groups),
    }))
    expect(selection).toHaveValue('builtin:dns')
    expect(localStorage.getItem(viewKey)).toBe(saved)
  })

  it('does not replay restored inputs or overwrite a new scope with a previous timer', async () => {
    vi.useFakeTimers()
    const onChange = vi.fn()
    const bar = filters => <StrictMode><FilterBar filters={filters} onChange={onChange} /></StrictMode>
    const view = render(bar({ time_range: '24h', ip: '192.0.2.1' }))
    await act(() => vi.advanceTimersByTimeAsync(500))
    expect(onChange).not.toHaveBeenCalled()
    fireEvent.change(screen.getByLabelText('IP address or subnet'), { target: { value: '192.0.2.2' } })
    view.rerender(bar({ time_range: '24h', ip: '192.0.2.3' }))
    await act(() => vi.advanceTimersByTimeAsync(500))
    expect(onChange).not.toHaveBeenCalled()
    expect(screen.getByLabelText('IP address or subnet')).toHaveValue('192.0.2.3')
    fireEvent.change(screen.getByLabelText('IP address or subnet'), { target: { value: '192.0.2.4' } })
    fireEvent.change(screen.getByLabelText('Search raw log'), { target: { value: 'example' } })
    await act(() => vi.advanceTimersByTimeAsync(399))
    expect(onChange).not.toHaveBeenCalled()
    await act(() => vi.advanceTimersByTimeAsync(1))
    expect(onChange).toHaveBeenCalledOnce()
    expect(onChange.mock.lastCall[0]).toMatchObject({ ip: '192.0.2.4', search: 'example' })
  })

  it('fetches suggestions only on demand, reuses prefetched interfaces and shows removable active filters', async () => {
    render(<LogStream interfaces={[{ name: 'br0', label: 'Example' }]} />)
    await screen.findByText('host-1.example.test')
    fireEvent.click(screen.getByRole('button', { name: 'Filters' }))
    expect(fetchServices).not.toHaveBeenCalled()
    expect(fetchProtocols).not.toHaveBeenCalled()
    fireEvent.focus(screen.getByLabelText('Interface'))
    expect(screen.getByRole('button', { name: /Example · br0/ })).toBeInTheDocument()
    expect(fetchInterfaces).not.toHaveBeenCalled()
    fireEvent.focus(screen.getByLabelText('Protocol'))
    fireEvent.click(await screen.findByRole('button', { name: 'UDP' }))
    await waitFor(() => expect(fetchLogs.mock.lastCall[0].protocol).toBe('UDP'))
    fireEvent.click(screen.getByRole('button', { name: 'Remove Protocol · UDP' }))
    await waitFor(() => expect(fetchLogs.mock.lastCall[0].protocol).toBeNull())
    expect(fetchProtocols).toHaveBeenCalledOnce()
    expect(fetchServices).not.toHaveBeenCalled()
  })

  it('sends the lightweight projection only to the table endpoint and clears old cursors even when a previous scope returns', async () => {
    fetchLogs.mockResolvedValue({ data: [row(1)], page_cursor: 'first', next_cursor: 'older', has_more: true })
    render(<LogStream />)
    await screen.findByText('host-1.example.test')
    expect(fetchLogs.mock.lastCall[0]).toMatchObject({ projection: 'table', count_mode: 'none' })
    expect(getExportUrl.mock.lastCall[0]).not.toHaveProperty('projection')
    fireEvent.click(screen.getByRole('button', { name: 'Next page' }))
    await waitFor(() => expect(fetchLogs.mock.lastCall[0].cursor).toBe('older'))
    fireEvent.change(screen.getByLabelText('Time range'), { target: { value: '1h' } })
    await waitFor(() => expect(fetchLogs.mock.lastCall[0]).toMatchObject({ time_range: '1h', page: 1, cursor: null }))
    fireEvent.change(screen.getByLabelText('Time range'), { target: { value: '24h' } })
    await waitFor(() => expect(fetchLogs.mock.lastCall[0]).toMatchObject({ time_range: '24h', page: 1, cursor: null }))
    await screen.findByText('host-1.example.test')
    fireEvent.click(screen.getByRole('button', { name: 'Time' }))
    await waitFor(() => expect(fetchLogs.mock.lastCall[0]).toMatchObject({ order: 'asc', pagination: 'cursor', page: 1 }))
  })
})

describe('Large pages and event details', () => {
  it('limits rendered rows, advertises the full count and reaches the end without requesting another page', async () => {
    localStorage.setItem('unifi-log-insight:rows-per-page', '1000')
    fetchLogs.mockResolvedValue({ data: Array.from({ length: 1000 }, (_, index) => row(index + 1)) })
    render(<LogStream />)
    const table = await screen.findByRole('table', { name: 'Log events' })
    expect(table).toHaveAttribute('aria-rowcount', '1001')
    expect(within(table).getAllByRole('row').length).toBeLessThan(50)
    const scroller = table.parentElement
    Object.defineProperty(scroller, 'clientHeight', { configurable: true, value: 580 })
    fireEvent.scroll(scroller, { target: { scrollTop: 990 * 58 } })
    expect(await screen.findByText('host-1000.example.test')).toBeInTheDocument()
    expect(screen.queryByText('host-1.example.test')).not.toBeInTheDocument()
    expect(fetchLogs).toHaveBeenCalledOnce()
  })

  it('aborts a superseded detail, never displays the wrong record, and offers retry independently of the page', async () => {
    let resolveFirst
    fetchLog.mockImplementationOnce(() => new Promise(resolve => { resolveFirst = resolve }))
      .mockRejectedValueOnce(new Error('temporary failure'))
      .mockResolvedValueOnce({ ...row(2), raw_log: 'Second record' })
    render(<LogStream />)
    fireEvent.click(await screen.findByRole('button', { name: 'View event 1' }))
    const dialog = await screen.findByRole('dialog', { name: 'Event details' })
    const signal = fetchLog.mock.calls[0][1].signal
    fireEvent.click(within(dialog).getByRole('button', { name: 'Next event' }))
    expect(signal.aborted).toBe(true)
    await screen.findByText('Could not load this event.')
    await act(async () => resolveFirst({ ...row(1), raw_log: 'First record' }))
    expect(screen.queryByText('First record')).toBeNull()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('Second record')).toBeInTheDocument()
    expect(within(dialog).getByText('DNS query')).toBeInTheDocument()
    expect(within(dialog).getByText('host-2.example.test')).toBeInTheDocument()
    expect(fetchLog.mock.calls.map(([id]) => id)).toEqual([1, 2, 2])
    fireEvent.click(within(dialog).getByRole('button', { name: 'Close event details' }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(fetchLogs).toHaveBeenCalledOnce()
  })

  it('distinguishes a failed page from an empty page and retries the active scope', async () => {
    fetchLogs.mockRejectedValueOnce(new Error('offline')).mockResolvedValueOnce({ data: [] })
    render(<LogStream />)
    await screen.findByRole('alert')
    expect(screen.queryByText('No matching events')).toBeNull()
    expect(screen.getByText('Page unavailable')).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }))
    expect(await screen.findByText('No matching events')).toBeInTheDocument()
    expect(fetchLogs).toHaveBeenCalledTimes(2)
  })
})
