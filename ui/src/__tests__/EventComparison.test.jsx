import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import LogStream from '../components/LogStream'
import { fetchLog, fetchLogs, fetchLogsBatch } from '../api'

vi.mock('../api', () => ({
  fetchLogs: vi.fn(), fetchLog: vi.fn(), fetchLogsBatch: vi.fn(),
  fetchSavedViews: async () => ({ views: [] }), fetchLogCountsByType: vi.fn(),
  fetchInterfaces: vi.fn(), fetchServices: vi.fn(), fetchProtocols: vi.fn(),
  getExportUrl: () => '/api/export',
}))
vi.mock('../components/DateRangePicker', () => ({ default: () => null }))
vi.mock('../components/LogDetail', () => ({ default: ({ log }) => <p>{log.dns_query}</p> }))

const row = id => ({
  id, timestamp: '2026-02-01T12:00:0' + id + '.000010+00:00',
  log_type: 'dns', src_ip: '192.0.2.1', dst_ip: '198.51.100.2', dst_port: 53, protocol: 'UDP',
  dns_query: 'host-' + id + '.example.test', threat_score: id === 1 ? 0 : null,
})
const button = name => screen.getByRole('button', { name })
const pin = id => fireEvent.click(button('Pin event ' + id))
const open = async () => {
  fireEvent.click(button('Compare'))
  return within(await screen.findByRole('dialog', { name: 'Compare events' }))
}

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear()
  sessionStorage.clear()
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
  fetchLogs.mockResolvedValue({ data: [1, 2, 3, 4, 5].map(row) })
  fetchLog.mockImplementation(async id => row(id))
  fetchLogsBatch.mockImplementation(async ids => ids.map(id => ({ ...row(id), raw_log: 'private body' })).reverse())
})
afterEach(cleanup)

it('pins without fetching details and compares a single batch in pin order, with meaningful zeros and accessible changes', async () => {
  const view = render(<LogStream />)
  await screen.findByText('host-1.example.test')
  pin(2)
  expect(button('Compare')).toBeDisabled()
  pin(1)
  pin(3)
  pin(4)
  expect(button('Pin event 5')).toBeDisabled()
  expect(fetchLog).not.toHaveBeenCalled()
  expect(fetchLogsBatch).not.toHaveBeenCalled()
  expect(screen.queryByRole('dialog')).toBeNull()
  const dialog = await open()
  const table = within(await dialog.findByRole('table', { name: 'Compared event fields' }))
  expect(fetchLogsBatch).toHaveBeenCalledOnce()
  expect(fetchLogsBatch.mock.calls[0][0]).toEqual([2, 1, 3, 4])
  expect(table.getAllByRole('columnheader').slice(1).map(h => h.querySelector('small').textContent)).toEqual(['#2', '#1', '#3', '#4'])
  expect(table.getByText('0%').closest('td')).toHaveAttribute('data-changed', 'true')
  expect(table.getByText('DNS query').closest('tr')).toHaveAttribute('data-diff', 'true')
  expect(table.getByText('Destination port')).toBeInTheDocument()
  expect(dialog.queryByText('private body')).toBeNull()
  fireEvent.click(dialog.getByRole('checkbox', { name: 'Differences only' }))
  expect(table.queryByText('Destination port')).toBeNull()
  expect(table.getByText('DNS query')).toBeInTheDocument()
  expect(screen.getByRole('button', { name: 'Paused' })).toBeInTheDocument()
  fireEvent.click(button('Close comparison'))
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(button('Live')).toBeInTheDocument()
  expect(JSON.stringify({ ...sessionStorage, ...localStorage })).not.toMatch(/host-2|private body|2026-02-01/)
  fireEvent.click(button('Remove pinned event 2'))
  expect(button('Pin event 5')).toBeEnabled()
  view.unmount()
  render(<LogStream />)
  await screen.findByText('host-1.example.test')
  expect(screen.queryByRole('region', { name: 'Pinned events' })).toBeNull()
})

it('preserves grouped occurrence counts and original end timestamps in comparison', async () => {
  const end = '2026-02-01T12:00:01.124578+00:00'
  const permit = id => ({ ...row(id), log_type: 'firewall', rule_action: 'allow', dns_query: null })
  fetchLogsBatch.mockResolvedValueOnce([{ ...permit(1), occurrence_count: 4, last_seen_at: end }, permit(2)])
  render(<LogStream />)
  await screen.findByText('host-1.example.test')
  pin(1)
  pin(2)
  const dialog = await open()
  const table = within(await dialog.findByRole('table', { name: 'Compared event fields' }))
  expect(table.getByText('Occurrences').closest('tr')).toHaveTextContent('4')
  expect(table.getByText('Last seen').closest('tr')).toHaveTextContent(end)
})

it('retains references across pages and compares correctly after a row disappeared or an ID was reused', async () => {
  fetchLogs.mockResolvedValueOnce({ data: [row(1)], page_cursor: 'first', next_cursor: 'next', has_more: true })
    .mockResolvedValueOnce({ data: [row(2), row(3)], page_cursor: 'next' })
  fetchLogsBatch.mockResolvedValueOnce([row(2), row(3), { ...row(1), timestamp: row(2).timestamp, dns_query: 'reused.example.test' }])
    .mockResolvedValueOnce([row(3)])
  render(<LogStream />)
  await screen.findByText('host-1.example.test')
  pin(1)
  fireEvent.click(button('Next page'))
  await screen.findByText('host-2.example.test')
  pin(2); pin(3)
  const dialog = await open()
  await dialog.findByText(/no longer available/)
  expect(dialog.queryByText('reused.example.test')).toBeNull()
  expect(dialog.getByText('host-2.example.test')).toBeInTheDocument()
  expect(dialog.getAllByRole('columnheader')[1]).toHaveTextContent(/^B/)
  fireEvent.click(dialog.getByRole('button', { name: 'Remove #1' }))
  expect(dialog.getAllByRole('columnheader')[1]).toHaveTextContent(/^A/)
  expect(fetchLogsBatch).toHaveBeenCalledOnce()
  expect(dialog.queryByRole('status')).toBeNull()
  fireEvent.click(button('Close comparison'))
  const next = await open()
  await next.findByText('Pin at least two available events to compare.')
  fireEvent.click(next.getByRole('button', { name: 'Remove #2' }))
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(button('Compare')).toBeDisabled()
  fireEvent.click(button('Clear pins'))
  expect(screen.queryByRole('region', { name: 'Pinned events' })).toBeNull()
})

it('handles failed requests, cancels pending comparison loads and ignores late results', async () => {
  let resolve
  fetchLogsBatch.mockRejectedValueOnce(new Error('boom'))
    .mockImplementationOnce(() => new Promise(done => { resolve = done }))
  render(<LogStream />)
  await screen.findByText('host-1.example.test')
  pin(1); pin(2)
  const dialog = await open()
  await dialog.findByRole('alert')
  fireEvent.click(dialog.getByRole('button', { name: 'Retry' }))
  await waitFor(() => expect(fetchLogsBatch).toHaveBeenCalledTimes(2))
  const signal = fetchLogsBatch.mock.calls[1][1].signal
  fireEvent.click(button('Close comparison'))
  expect(signal.aborted).toBe(true)
  await act(async () => resolve([row(1), row(2)]))
  expect(screen.queryByRole('dialog')).toBeNull()
  expect(fetchLogs).toHaveBeenCalledOnce()
})

it('pins and unpins via event details, including keyboard navigation', async () => {
  render(<LogStream />)
  const first = await screen.findByRole('button', { name: 'Pin event 1' })
  first.focus()
  fireEvent.keyDown(first, { key: 'ArrowDown' })
  expect(button('Pin event 2')).toHaveFocus()
  fireEvent.keyDown(button('Pin event 2'), { key: 'End' })
  expect(button('Pin event 5')).toHaveFocus()
  fireEvent.click(button('View event 2'))
  const dialog = await screen.findByRole('dialog')
  fireEvent.click(button('Pin selected event'))
  fireEvent.keyDown(dialog, { key: 'ArrowRight' })
  await within(dialog).findByText('host-3.example.test')
  fireEvent.click(button('Pin selected event'))
  expect(button('Compare')).toBeEnabled()
  fireEvent.click(button('Unpin selected event'))
  fireEvent.click(button('Close event details'))
  expect(button('Compare')).toBeDisabled()
  expect(button('Unpin event 2')).toBeInTheDocument()
})
