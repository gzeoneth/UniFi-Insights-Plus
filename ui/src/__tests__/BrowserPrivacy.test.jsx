import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import BrowserPrivacy from '../components/BrowserPrivacy'
import { clearConsoleSession } from '../lib/consoleSession'
import {
  readPreference, setSharedBrowser, sharedBrowser, writePreference, writeTextPreference,
} from '../lib/preferences'

const logKey = 'unifi-log-insight:log-filters:v1'
const filterKeys = [
  'flowview_filters', logKey,
  ...['log-types', 'rule-action', 'direction', 'log-view-selection',
    'rule-usage-filters', 'rule-usage-view-selection', 'firewall-zone-pair',
    'firewall-filters', 'firewall-expanded-groups', 'map-camera', 'map-date-window',
    'exclusion-selection', 'exclusion-picker', 'exclusion-default', 'exclusions-show-all'].map(name => 'unifi-log-insight:' + name),
]
const example = { ip: '192.0.2.30', search: 'host.example.test' }
const toggle = () => screen.getByRole('switch', { name: 'Shared browser' })
const confirm = () => screen.getByRole('button', { name: 'Forget filters and enable' })

beforeEach(() => {
  localStorage.clear()
  sessionStorage.clear()
  clearConsoleSession()
})
afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
  clearConsoleSession()
})

it('requires confirmation to forget filters and keeps ordinary preferences and unrelated keys', () => {
  const untouched = {
    ui_theme: 'light',
    'unifi-log-insight:rows-per-page': '200',
    'unifi-log-insight:hidden-columns': '["asn"]',
    'unifi-log-insight:active-tab': '"dashboard"',
    'other:log-filters:v1': 'unrelated',
  }
  for (const store of [localStorage, sessionStorage]) {
    for (const [key, value] of Object.entries(untouched)) store.setItem(key, value)
    for (const key of filterKeys) store.setItem(key, JSON.stringify(example))
  }
  const view = render(<BrowserPrivacy />)
  expect(toggle()).not.toBeChecked()
  fireEvent.click(toggle())
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
  expect(sharedBrowser()).toBe(false)
  expect(readPreference(logKey)).toEqual(example)
  expect(sessionStorage.getItem(logKey)).toBe(JSON.stringify(example))

  fireEvent.click(toggle())
  fireEvent.click(confirm())
  expect(toggle()).toBeChecked()
  for (const store of [localStorage, sessionStorage]) {
    for (const key of filterKeys) expect(store.getItem(key)).toBeNull()
    expect({ ...store }).toMatchObject(untouched)
  }
  view.unmount()
  render(<BrowserPrivacy />)
  expect(toggle()).toBeChecked()
})

it('keeps shared filters in memory across view changes, then forgets them on sign-out or opting out', () => {
  expect(setSharedBrowser(true)).toBe(true)
  for (const key of filterKeys) {
    expect(writePreference(key, example)).toBe(true)
    expect(readPreference(key)).toEqual(example)
    expect(localStorage.getItem(key)).toBeNull()
    expect(sessionStorage.getItem(key)).toBeNull()
  }
  writeTextPreference('ui_theme', 'light')
  writeTextPreference('unifi-log-insight:direction', 'outbound')
  expect(readPreference('unifi-log-insight:direction')).toBe('outbound')
  expect(localStorage.getItem('unifi-log-insight:direction')).toBeNull()
  clearConsoleSession()
  for (const key of filterKeys) expect(readPreference(key, null)).toBeNull()
  expect(sharedBrowser()).toBe(true)
  expect(readPreference('ui_theme')).toBe('light')

  writePreference(logKey, example)
  render(<BrowserPrivacy />)
  fireEvent.click(toggle())
  expect(toggle()).not.toBeChecked()
  expect(readPreference(logKey, null)).toBeNull()
  writePreference(logKey, example)
  clearConsoleSession()
  expect(readPreference(logKey)).toEqual(example)
})

it('follows a change in another tab without migrating old tab-local filters to persistent storage', () => {
  render(<BrowserPrivacy />)
  localStorage.setItem('unifi-log-insight:shared-browser', '1')
  sessionStorage.setItem(logKey, JSON.stringify(example))
  fireEvent(window, new StorageEvent('storage', { key: 'unifi-log-insight:shared-browser', newValue: '1' }))
  expect(toggle()).toBeChecked()
  expect(readPreference(logKey, null)).toBeNull()
  expect(localStorage.getItem(logKey)).toBeNull()
})

it('reports unavailable storage and defaults to in-memory filters when browser access is blocked', () => {
  render(<BrowserPrivacy />)
  fireEvent.click(toggle())
  const blocked = () => { throw new DOMException('Storage unavailable', 'SecurityError') }
  vi.spyOn(Storage.prototype, 'setItem').mockImplementation(blocked)
  vi.spyOn(Storage.prototype, 'getItem').mockImplementation(blocked)
  fireEvent.click(confirm())
  expect(screen.getByRole('alert')).toHaveTextContent(/could not be confirmed/i)
  expect(sharedBrowser()).toBe(true)
  expect(writePreference(logKey, example)).toBe(true)
  expect(readPreference(logKey)).toEqual(example)
})

it('keeps clearing other filters when one storage operation fails', () => {
  localStorage.setItem('flowview_filters', JSON.stringify(example))
  sessionStorage.setItem(logKey, JSON.stringify(example))
  const remove = Storage.prototype.removeItem
  vi.spyOn(Storage.prototype, 'removeItem').mockImplementation(function (key) {
    if (this === localStorage && key === logKey) throw new DOMException('Unavailable')
    return remove.call(this, key)
  })
  expect(setSharedBrowser(true)).toBe(false)
  expect(localStorage.getItem('flowview_filters')).toBeNull()
  expect(sessionStorage.getItem(logKey)).toBeNull()
})
