import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import {
  CACHE_LIMIT, CACHE_TTL_MS, cacheGeneration, clearResultCache,
  readCache, readCacheEntry, removeCache, writeCache,
} from '../lib/sessionCache'

const host = '192.0.2.31'
const start = Date.UTC(2026, 0, 1)

beforeEach(() => {
  vi.useFakeTimers()
  vi.setSystemTime(start)
  localStorage.clear()
  sessionStorage.clear()
  clearResultCache()
})
afterEach(() => {
  vi.useRealTimers()
  vi.unstubAllGlobals()
})

it('ignores and purges only legacy result entries, keeping new results and query keys out of browser storage', () => {
  const prefixes = ['dashboard', 'sankey', 'zone-matrix', 'host-detail', 'ip-pairs']
  for (const prefix of prefixes) {
    sessionStorage.setItem(prefix + ':v1:' + host, JSON.stringify({ fetchedAt: start, data: { count: 3 } }))
    expect(readCache(prefix, host)).toBeNull()
  }
  sessionStorage.setItem('dashboard:layout', 'compact')
  sessionStorage.setItem('other:v1:state', 'saved')
  clearResultCache()
  for (const prefix of prefixes) {
    writeCache(prefix, host, { count: 6 })
    expect(readCache(prefix, host)).toEqual({ count: 6 })
  }
  expect({ ...sessionStorage }).toEqual({ 'dashboard:layout': 'compact', 'other:v1:state': 'saved' })
  expect(localStorage.length).toBe(0)
})

it('expires at the original deadline even after a hit, and discards entries after clock rollback', () => {
  writeCache('dashboard', 'overview', { total: 4 })
  vi.setSystemTime(start + CACHE_TTL_MS - 1)
  expect(readCacheEntry('dashboard', 'overview')).toEqual({ fetchedAt: start, data: { total: 4 } })
  vi.setSystemTime(start + CACHE_TTL_MS)
  expect(readCache('dashboard', 'overview')).toBeNull()

  writeCache('host-detail', host, { total: 10 })
  vi.setSystemTime(start + CACHE_TTL_MS + 30_000)
  expect(readCache('host-detail', host, 30_000)).toBeNull()
  expect(readCache('host-detail', host)).toBeNull()

  writeCache('dashboard', 'example', { total: 2 })
  vi.setSystemTime(start)
  expect(readCache('dashboard', 'example')).toBeNull()
  vi.setSystemTime(start + CACHE_TTL_MS + 30_001)
  expect(readCache('dashboard', 'example')).toBeNull()
})

it('evicts the least recently used result across panels and invalidates an exact scope', () => {
  expect(CACHE_LIMIT).toBe(24)
  for (let i = 0; i < CACHE_LIMIT; i++) writeCache('dashboard', String(i), { total: i })
  expect(readCache('dashboard', '0')).toEqual({ total: 0 })
  writeCache('dashboard', '2', { total: 100 })
  writeCache('ip-pairs', '0', { total: 8 })
  expect(readCache('dashboard', '1')).toBeNull()
  expect(readCache('dashboard', '2')).toEqual({ total: 100 })
  expect(readCache('dashboard', '3')).toEqual({ total: 3 })
  removeCache('ip-pairs', '0')
  expect(readCache('ip-pairs', '0')).toBeNull()
  expect(readCache('dashboard', '0')).toEqual({ total: 0 })
})

it('prevents late writes from overwriting a newer session even if legacy storage is unavailable', () => {
  const started = cacheGeneration()
  writeCache('host-detail', host, { total: 4 }, started)
  vi.stubGlobal('sessionStorage', { get length() { throw new DOMException('Storage unavailable', 'SecurityError') } })
  clearResultCache()
  expect(cacheGeneration()).not.toBe(started)
  expect(readCache('host-detail', host)).toBeNull()
  writeCache('host-detail', host, { total: 7 })
  writeCache('host-detail', host, { total: 99 }, started)
  writeCache('dashboard', 'old', { total: 22 }, started)
  expect(readCache('host-detail', host)).toEqual({ total: 7 })
  expect(readCache('dashboard', 'old')).toBeNull()
})
