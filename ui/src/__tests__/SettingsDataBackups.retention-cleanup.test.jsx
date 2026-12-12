/**
 * Component tests for retention cleanup, purge and migration in SettingsDataBackups.
 *
 * Tests the polling, message, and count-refresh behavior by leveraging
 * the mount-time cleanup status detection (which sets showCleanup=true
 * when a running job is detected).
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'
import { render, screen, fireEvent, act, cleanup } from '@testing-library/react'

// ── Mocks ────────────────────────────────────────────────────────────────────

const mockFetchRetentionCleanupStatus = vi.fn()
const mockFetchLogCountsByType = vi.fn()
const mockPurge = vi.fn()

vi.mock('../api', () => ({
  fetchRetentionConfig: vi.fn(() => Promise.resolve({
    retention_days: 60, dns_retention_days: 10, retention_time: '03:00',
  })),
  updateRetentionConfig: vi.fn(() => Promise.resolve({ success: true })),
  runRetentionCleanup: vi.fn(() => Promise.resolve({ success: true, status: 'running' })),
  fetchRetentionCleanupStatus: (...args) => mockFetchRetentionCleanupStatus(...args),
  exportConfig: vi.fn(() => Promise.resolve({})),
  importConfig: vi.fn(() => Promise.resolve({})),
  testMigrationConnection: vi.fn(() => Promise.resolve({ success: true })),
  startMigration: vi.fn(() => Promise.resolve({ success: true })),
  getMigrationStatus: vi.fn(() => Promise.resolve({ status: 'idle', is_external: false })),
  patchMigrationCompose: vi.fn(() => Promise.resolve({})),
  fetchLogCountsByType: (...args) => mockFetchLogCountsByType(...args),
  purgeLogsByType: vi.fn(() => Promise.resolve({})),
  fetchPurgeStatus: () => mockPurge(),
  fetchUiSettings: vi.fn(() => Promise.resolve({
    wifi_processing_enabled: true, system_processing_enabled: true,
  })),
  updateUiSettings: vi.fn(() => Promise.resolve({})),
}))

vi.mock('../components/CopyButton', () => ({ default: (props) => <button>{props.text}</button> }))
vi.mock('../components/InfoTooltip', () => ({ default: () => <span /> }))
vi.mock('../components/SyslogToggle', () => ({ default: () => <div /> }))

import SettingsDataBackups from '../components/SettingsDataBackups'
import { getMigrationStatus, startMigration, testMigrationConnection, patchMigrationCompose } from '../api'

const advance = ms => act(async () => { await vi.advanceTimersByTimeAsync(ms) })

afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

beforeEach(() => {
  vi.useFakeTimers()
  vi.clearAllMocks()
  mockPurge.mockResolvedValue({})
  mockFetchLogCountsByType.mockResolvedValue({
    firewall: 1000, dns: 500, wifi: 200, system: 50,
  })
})


describe('Retention cleanup async job flow', () => {
  it('detects in-progress cleanup on mount and shows running button', async () => {
    mockFetchRetentionCleanupStatus.mockResolvedValue({
      status: 'running', deleted_so_far: 300, phase: 'non_dns',
    })

    await act(async () => {
      render(<SettingsDataBackups totalLogs={1750} storage={null} onSaved={() => {}} />)
    })

    expect(screen.getByText(/Cleaning up/)).toBeInTheDocument()
  })

  it('transitions from running to complete and refreshes log counts', async () => {
    let pollCount = 0
    mockFetchRetentionCleanupStatus.mockImplementation(() => {
      pollCount++
      // Mount check returns running, first poll still running, second poll complete
      if (pollCount <= 2) return Promise.resolve({ status: 'running', deleted_so_far: 100, phase: 'dns' })
      return Promise.resolve({ status: 'complete', deleted_so_far: 250, dns_deleted: 100, non_dns_deleted: 150 })
    })

    await act(async () => {
      render(<SettingsDataBackups totalLogs={1750} storage={null} onSaved={() => {}} />)
    })

    const countCallsBefore = mockFetchLogCountsByType.mock.calls.length

    // Wait for the complete message to appear via polling
    await advance(3000)
    await advance(3000)
    expect(screen.getByText(/Cleanup complete/)).toBeInTheDocument()

    expect(screen.getByText(/250/)).toBeInTheDocument()
    // Log counts must have been refreshed
    expect(mockFetchLogCountsByType.mock.calls.length).toBeGreaterThan(countCallsBefore)
  })

  it('shows partial failure with deleted count and error', async () => {
    let pollCount = 0
    mockFetchRetentionCleanupStatus.mockImplementation(() => {
      pollCount++
      if (pollCount <= 1) return Promise.resolve({ status: 'running', deleted_so_far: 50, phase: 'dns' })
      return Promise.resolve({ status: 'partial', deleted_so_far: 75, error: 'disk full' })
    })

    await act(async () => {
      render(<SettingsDataBackups totalLogs={1750} storage={null} onSaved={() => {}} />)
    })

    await advance(3000)
    expect(screen.getByText(/partially done/i)).toBeInTheDocument()

    // The message should contain both the count and the error
    expect(screen.getByText(/75.*removed.*disk full/)).toBeInTheDocument()
    // Partial deletes rows too — counts should refresh
    expect(mockFetchLogCountsByType.mock.calls.length).toBeGreaterThan(1)
  })

  it('shows failure message on failed status', async () => {
    let pollCount = 0
    mockFetchRetentionCleanupStatus.mockImplementation(() => {
      pollCount++
      if (pollCount <= 1) return Promise.resolve({ status: 'running', deleted_so_far: 0, phase: 'dns' })
      return Promise.resolve({ status: 'failed', deleted_so_far: 0, error: 'connection lost' })
    })

    await act(async () => {
      render(<SettingsDataBackups totalLogs={1750} storage={null} onSaved={() => {}} />)
    })

    await advance(3000)
    expect(screen.getByText(/Cleanup failed/)).toBeInTheDocument()

    expect(screen.getByText(/connection lost/)).toBeInTheDocument()
  })
})

describe('cleanup status verification', () => {
  const running = { status: 'running', started_at: 11, deleted_so_far: 10, total_rows: 20, batch: 1, total_batches: 2 }
  const mount = async () => { await act(async () => { render(<SettingsDataBackups />) }) }

  it.each([
    ['expired', { status: 'idle' }, {}],
    ['replaced', { status: 'complete', deleted_so_far: 15, started_at: 12 }, { wifi: { status: 'complete', started_at: 12, deleted_so_far: 14 } }],
  ])('does not infer completion from %s jobs', async (_, cleanupStatus, purgeStatus) => {
    mockFetchRetentionCleanupStatus.mockResolvedValueOnce(running).mockResolvedValue(cleanupStatus)
    mockPurge.mockResolvedValueOnce({ wifi: running }).mockResolvedValue(purgeStatus)
    await mount()
    await advance(3000)
    expect(screen.getByText(/Retention cleanup status expired or changed/)).toBeInTheDocument()
    expect(screen.getByText(/WIFI cleanup status expired or changed/)).toBeInTheDocument()
    expect(screen.queryByText(/Cleanup complete|Deleted .* log records|cleanup finished/i)).toBeNull()
    await advance(12000)
    expect(mockPurge).toHaveBeenCalledTimes(2)
    expect(mockFetchRetentionCleanupStatus).toHaveBeenCalledTimes(2)
  })

  it('serializes a slow purge status request and shows both terminal results', async () => {
    mockFetchRetentionCleanupStatus.mockResolvedValue({ status: 'idle' })
    let finish
    mockPurge.mockResolvedValueOnce({ wifi: running, system: running })
      .mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    await mount()
    await advance(12000)
    expect(mockPurge).toHaveBeenCalledTimes(2)
    await act(async () => finish({
      wifi: { ...running, status: 'complete' },
      system: { ...running, status: 'failed', error: 'offline' },
    }))
    expect(screen.getByText(/Deleted 10 wifi log records/)).toHaveTextContent('Failed to delete system logs')
    expect(mockFetchLogCountsByType).toHaveBeenCalledTimes(2)
  })

  it('blocks destructive actions when status is unavailable and lets the user retry', async () => {
    mockFetchRetentionCleanupStatus.mockResolvedValue({ status: 'idle' })
    mockPurge.mockRejectedValueOnce(new Error('offline'))
    await mount()
    expect(screen.getByRole('alert')).toHaveTextContent('Could not refresh log cleanup status')
    expect(screen.getAllByText('Delete All').every(button => button.disabled)).toBe(true)
    await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Retry' })))
    expect(screen.queryByRole('alert')).toBeNull()
    expect(screen.getAllByText('Delete All').every(button => !button.disabled)).toBe(true)
  })
})

describe('migration state and target verification', () => {
  const target = { host: 'completed.example.test', port: 6432, user: 'example', dbname: 'archive', sslmode: 'require' }
  const complete = { status: 'complete', details: { target } }
  const button = name => screen.getByRole('button', { name })
  const click = async name => { await act(async () => fireEvent.click(button(name))) }
  const input = (label, value) => fireEvent.change(screen.getByLabelText(label), { target: { value } })
  const mount = async () => { await act(async () => { render(<SettingsDataBackups />) }) }
  const prepare = async () => {
    await mount()
    input('Host', 'attempted.example.test')
    input('Username', 'test')
    await click('Test Connection')
  }

  beforeEach(() => {
    mockFetchRetentionCleanupStatus.mockResolvedValue({ status: 'idle' })
    getMigrationStatus.mockResolvedValue({ status: 'idle' })
  })

  it('locks connection fields and controls through testing and starting, including repeat clicks', async () => {
    let resolveTest, resolveStart
    testMigrationConnection.mockImplementationOnce(() => new Promise(resolve => { resolveTest = resolve }))
    startMigration.mockImplementationOnce(() => new Promise(resolve => { resolveStart = resolve }))
    await prepare()
    expect(button('Testing...')).toBeDisabled()
    expect(button('Start Migration')).toBeDisabled()
    for (const field of ['Host', 'Port', 'Database Name', 'Username', 'Password', 'SSL Mode']) {
      expect(screen.getByLabelText(field)).toBeDisabled()
    }
    await act(async () => resolveTest({ success: true }))
    await click('Start Migration')
    expect(button('Test Connection')).toBeDisabled()
    expect(button('Starting…')).toBeDisabled()
    expect(screen.getByLabelText('Host')).toBeDisabled()
    await click('Starting…')
    expect(startMigration).toHaveBeenCalledTimes(1)
    await act(async () => resolveStart({ success: true }))
    expect(screen.queryByText(/migration is complete/i)).toBeNull()
    getMigrationStatus.mockResolvedValueOnce({ status: 'running', step: 'Copying' })
    await advance(3000)
    expect(screen.getByText('Copying')).toBeInTheDocument()
  })

  it('invalidates a successful connection test on every target edit', async () => {
    await prepare()
    for (const [field, value] of [['Host', 'other.example.test'], ['Port', '5433'], ['Username', 'new'], ['Password', 'example'], ['SSL Mode', 'require']]) {
      expect(button('Start Migration')).toBeEnabled()
      input(field, value)
      expect(button('Start Migration')).toBeDisabled()
      await click('Test Connection')
    }
  })

  it('checks a conflicting job immediately and generates Compose only for the reported completed target', async () => {
    startMigration.mockRejectedValueOnce(Object.assign(new Error('already running'), { status: 409 }))
    await prepare()
    getMigrationStatus.mockResolvedValueOnce({ status: 'running', step: 'Checking tables' }).mockResolvedValueOnce(complete)
    await click('Start Migration')
    expect(screen.getByText(/Another migration was already running/)).toBeInTheDocument()
    expect(screen.getByText('Checking tables')).toBeInTheDocument()
    expect(screen.queryByText('Continue')).toBeNull()
    await advance(3000)
    expect(screen.getByText(/completed.example.test/)).toBeInTheDocument()
    await click('Continue')
    const compose_yaml = 'services: {}'
    fireEvent.change(screen.getByPlaceholderText(/Paste your docker-compose/), { target: { value: compose_yaml } })
    await click('Generate Updated Compose')
    expect(patchMigrationCompose).toHaveBeenCalledWith({ compose_yaml, ...target })
    expect(startMigration).toHaveBeenCalledOnce()
  })

  it('does not treat an idle response after a conflict as a successful migration', async () => {
    startMigration.mockRejectedValueOnce(Object.assign(new Error('already running'), { status: 409 }))
    await prepare()
    await click('Start Migration')
    expect(screen.getByText(/Migration status expired/)).toBeInTheDocument()
    expect(screen.queryByText('Continue')).toBeNull()
    await click('Back to Configuration')
    expect(screen.getByLabelText('Host')).toHaveValue('')
    expect(button('Start Migration')).toBeDisabled()
  })

  it('does not generate Compose from incomplete or missing target settings on reopen', async () => {
    getMigrationStatus.mockResolvedValueOnce({ status: 'complete', details: { target: { ...target, user: '' } } })
    await mount()
    expect(screen.getByRole('alert')).toHaveTextContent('Compose generation is unavailable')
    expect(button('Continue')).toBeDisabled()
    expect(patchMigrationCompose).not.toHaveBeenCalled()
  })

  it('uses only the completed target fields after reopening a finished migration', async () => {
    getMigrationStatus.mockResolvedValueOnce({ status: 'complete', details: { target: { ...target, extra: 'ignored' } } })
    await mount()
    await click('Continue')
    const compose_yaml = 'services: {}'
    fireEvent.change(screen.getByPlaceholderText(/Paste your docker-compose/), { target: { value: compose_yaml } })
    await click('Generate Updated Compose')
    expect(patchMigrationCompose).toHaveBeenCalledWith({ compose_yaml, ...target })
  })
})
