import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import App from '../App'
import { fetchLogs, fetchSavedViews, setAuthExpiredHandler } from '../api'
import { clearConsoleSession, LOGOUT_KEY } from '../lib/consoleSession'
import { readPreference, setSharedBrowser, writePreference } from '../lib/preferences'
import { beginMeasurement, getRequestTimings } from '../lib/requestTimings'
import { cacheGeneration, readCache, writeCache } from '../lib/sessionCache'

vi.mock('../components/LogStream', () => ({ default: () => <p>Signed-in panel</p> }))
vi.mock('../components/Login', () => ({ default: () => <p>Sign-in form</p> }))

const filterKey = 'unifi-log-insight:log-filters:v1'
const scope = '192.0.2.9'
const response = (body, status = 200) => ({ ok: status === 200, status, json: async () => body })
const fixtures = {
  '/api/auth/status': { is_https: true, auth_enabled_effective: true, setup_complete: true },
  '/api/auth/me': { authenticated: true },
  '/api/health': { status: 'ok' },
  '/api/config': { setup_complete: true, interface_labels: { eth0: 'Example' } },
  '/api/interfaces': { interfaces: [] },
  '/api/views': { views: [] },
}

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  clearConsoleSession()
  window.history.replaceState(null, '', '/#logs')
  vi.stubGlobal('fetch', vi.fn(async url => {
    const path = url.split('?')[0]
    if (!Object.hasOwn(fixtures, path)) throw new Error('Unexpected test request')
    return response(fixtures[path])
  }))
})
afterEach(() => {
  cleanup()
  setAuthExpiredHandler(null)
  vi.unstubAllGlobals()
  clearConsoleSession()
})

it.each([['fresh', true, true], ['stale', true, false], ['fresh', false, false]])(
  'describes grouped totals only when a %s summary confirms grouping is %s', async (status, enabled, shown) => {
    fetch.mockImplementation(async url => {
      const path = url.split('?')[0]
      return response(path === '/api/health' ? { status: 'ok', ingestion: { status, writes: { rollup_enabled: enabled } } } : fixtures[path])
    })
    render(<App />)
    await screen.findByText('Signed-in panel')
    const notice = /Totals count stored rows/
    if (shown) expect(await screen.findByText(notice)).toBeInTheDocument()
    else expect(screen.queryByText(notice)).toBeNull()
  })

it('drops cached results, transient filters and timings on a logout signal from another tab', async () => {
  setSharedBrowser(true)
  render(<App />)
  await screen.findByText('Signed-in panel')
  const started = cacheGeneration()
  writeCache('host-detail', scope, { total: 2 })
  writePreference(filterKey, { ip: scope })
  beginMeasurement('/api/logs')({ status: 200 })
  expect(getRequestTimings()).toHaveLength(1)
  const storage = key => fireEvent(window, new StorageEvent('storage', {
    key, newValue: '123', storageArea: localStorage,
  }))
  storage('unrelated:logout')
  expect(screen.getByText('Signed-in panel')).toBeInTheDocument()
  expect(readCache('host-detail', scope)).toEqual({ total: 2 })
  storage(LOGOUT_KEY)
  await screen.findByText('Sign-in form')
  expect(screen.queryByText('Signed-in panel')).toBeNull()
  expect(cacheGeneration()).not.toBe(started)
  expect(readCache('host-detail', scope)).toBeNull()
  expect(readPreference(filterKey, null)).toBeNull()
  expect(getRequestTimings()).toEqual([])
  expect(fetch.mock.calls.some(([url]) => url === '/api/auth/logout')).toBe(false)
})

it('hides the console and clears results immediately, notifying other tabs only after confirmed sign-out', async () => {
  render(<App />)
  await screen.findByText('Signed-in panel')
  writeCache('host-detail', scope, { total: 2 })
  let finish
  fetch.mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
  fireEvent.click(screen.getByRole('button', { name: 'Sign Out' }))
  expect(fetch.mock.lastCall[0]).toBe('/api/auth/logout')
  expect(screen.queryByText('Signed-in panel')).toBeNull()
  expect(readCache('host-detail', scope)).toBeNull()
  expect(localStorage.getItem(LOGOUT_KEY)).toBeNull()
  await act(async () => finish(response({})))
  await screen.findByText('Sign-in form')
  expect(localStorage.getItem(LOGOUT_KEY)).toMatch(/^\d+$/)
})

it.each([200, 401])('discards a late %i response from an old session without affecting the new one', async status => {
  const expire = vi.fn()
  setAuthExpiredHandler(expire)
  let finish
  fetch.mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
  const previous = fetchLogs({ ip: scope })
  clearConsoleSession()
  finish(response({ data: [{ id: 1 }] }, status))
  await expect(previous).rejects.toMatchObject({ name: 'AbortError' })
  expect(expire).not.toHaveBeenCalled()
  expect(getRequestTimings()).toEqual([])
  fetch.mockResolvedValueOnce(response({ data: [] }))
  await expect(fetchLogs()).resolves.toEqual({ data: [] })
  expect(getRequestTimings()).toHaveLength(1)
})

it('isolates metadata reads across sessions even when a previous response is still decoding', async () => {
  let finish
  const decode = vi.fn(() => new Promise(resolve => { finish = resolve }))
  fetch.mockResolvedValueOnce({ ok: true, status: 200, json: decode })
  const stale = fetchSavedViews()
  await vi.waitFor(() => expect(decode).toHaveBeenCalledOnce())
  clearConsoleSession()
  const fresh = fetchSavedViews()
  expect(fetch).toHaveBeenCalledTimes(2)
  finish({ views: [{ id: 5 }] })
  await expect(stale).rejects.toMatchObject({ name: 'AbortError' })
  await expect(fresh).resolves.toEqual({ views: [] })
})
