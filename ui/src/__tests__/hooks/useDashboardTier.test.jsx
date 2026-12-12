import { act, cleanup, fireEvent, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import useDashboardTier from '../../hooks/useDashboardTier'
import { CACHE_TTL_MS, readCache, writeCache } from '../../lib/sessionCache'

const flush = async () => { await act(async () => { await Promise.resolve() }) }
const advance = async ms => { await act(async () => { await vi.advanceTimersByTimeAsync(ms) }) }
const visible = value => {
  Object.defineProperty(document, 'visibilityState', { configurable: true, value })
  fireEvent(document, new Event('visibilitychange'))
}
beforeEach(() => { vi.useFakeTimers(); sessionStorage.clear(); visible('visible') })
afterEach(() => { cleanup(); vi.useRealTimers() })

describe('dashboard tier scheduling', () => {
  it('waits for the earlier tier to settle before starting its wide query', async () => {
    const fetcher = vi.fn().mockResolvedValue({ total: 5 })
    const { result, rerender } = renderHook(({ ready }) =>
      useDashboardTier('tables', '24h', null, fetcher, { ready }),
    { initialProps: { ready: false } })
    await advance(CACHE_TTL_MS * 2)
    expect(fetcher).not.toHaveBeenCalled()
    rerender({ ready: true })
    await flush()
    expect(fetcher).toHaveBeenCalledTimes(1)
    expect(result.current.data.total).toBe(5)
    expect(result.current.loading).toBe(false)
  })

  it('reuses fresh cache then refreshes without overlapping a slow query', async () => {
    writeCache('dashboard', 'overview:1h:', { total: 5 })
    let finish
    const fetcher = vi.fn(() => new Promise(resolve => { finish = resolve }))
    const { result } = renderHook(() => useDashboardTier('overview', '1h', null, fetcher))
    await flush()
    expect(result.current.data.total).toBe(5)
    expect(fetcher).not.toHaveBeenCalled()
    await advance(CACHE_TTL_MS + 1)
    expect(fetcher).toHaveBeenCalledTimes(1)
    await advance(CACHE_TTL_MS * 2)
    expect(fetcher).toHaveBeenCalledTimes(1)
    await act(async () => finish({ total: 10 }))
    expect(result.current.data.total).toBe(10)
  })

  it('coalesces filter changes and keeps cached scopes separate', async () => {
    let finish
    const fetcher = vi.fn().mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
      .mockResolvedValue({ total: 7 })
    const { result, rerender } = renderHook(({ range }) => useDashboardTier('tables', range, null, fetcher),
      { initialProps: { range: '24h' } })
    rerender({ range: '7d' }); rerender({ range: '1h' })
    expect(fetcher).toHaveBeenCalledTimes(1)
    expect(result.current.data).toBeNull()
    await act(async () => finish({ total: 99 }))
    expect(fetcher).toHaveBeenCalledTimes(2)
    expect(fetcher.mock.lastCall[0]).toBe('1h')
    expect(result.current.data.total).toBe(7)
  })

  it('does not request hidden tabs and reports a failed refresh as stale', async () => {
    visible('hidden')
    const fetcher = vi.fn().mockResolvedValueOnce({ total: 7 }).mockRejectedValue(new Error('unavailable'))
    const { result } = renderHook(() => useDashboardTier('charts', '24h', null, fetcher))
    await advance(CACHE_TTL_MS * 2)
    expect(fetcher).not.toHaveBeenCalled()
    visible('visible'); await flush()
    expect(result.current.status).toBe('loaded')
    await advance(CACHE_TTL_MS + 1)
    expect(result.current.status).toBe('stale')
    expect(result.current.data.total).toBe(7)
  })

  it('aborts a hidden query and immediately resumes after a quick return', async () => {
    let signal
    const fetcher = vi.fn().mockImplementationOnce((_, __, options) => {
      signal = options.signal
      return new Promise((resolve, reject) => signal.addEventListener('abort', () => {
        reject(new DOMException('Stopped', 'AbortError'))
      }))
    }).mockResolvedValue({ total: 9 })
    const { result } = renderHook(() => useDashboardTier('overview', '24h', null, fetcher))
    await flush()
    visible('hidden')
    expect(signal.aborted).toBe(true)
    visible('visible')
    await flush()
    expect(fetcher).toHaveBeenCalledTimes(2)
    expect(result.current.data.total).toBe(9)
    expect(result.current.status).toBe('loaded')
  })
})

describe('dashboard cache age and refresh controls', () => {
  it('refreshes at the original expiry even after revisiting a cached view', async () => {
    const savedAt = Date.now()
    writeCache('dashboard', 'overview:24h:', { total: 40 })
    await advance(CACHE_TTL_MS - 1500)
    const fetcher = vi.fn().mockResolvedValue({ total: 43 })
    const { result, rerender } = renderHook(() => useDashboardTier('overview', '24h', null, fetcher))
    await flush()
    expect(result.current.fetchedAt).toBe(savedAt)
    const spy = vi.spyOn(Storage.prototype, 'getItem')
    rerender()
    rerender()
    expect(spy).not.toHaveBeenCalled()
    spy.mockRestore()
    await advance(1499)
    expect(fetcher).not.toHaveBeenCalled()
    await advance(1)
    expect(result.current.data.total).toBe(43)
    await advance(CACHE_TTL_MS - 1)
    expect(fetcher).toHaveBeenCalledTimes(1)
    await advance(1)
    expect(fetcher).toHaveBeenCalledTimes(2)
  })

  it('bypasses even a fresh cache on request and preserves stale data on failure', async () => {
    writeCache('dashboard', 'overview:24h:', { total: 40 })
    const fetcher = vi.fn().mockRejectedValueOnce(new Error('failed')).mockResolvedValue({ total: 50 })
    const { result } = renderHook(() => useDashboardTier('overview', '24h', null, fetcher))
    await flush()
    await act(async () => result.current.refresh())
    expect(result.current.status).toBe('stale')
    expect(readCache('dashboard', 'overview:24h:')).toBeNull()
    expect(result.current.data.total).toBe(40)
    await act(async () => result.current.refresh())
    expect(result.current.data.total).toBe(50)
    expect(result.current.status).toBe('loaded')
  })
})
