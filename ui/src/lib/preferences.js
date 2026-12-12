import { TR_KEY } from '../utils'

export const TIME_RANGES = ['1h', '6h', '24h', '7d', '30d', '60d', '90d', '180d', '365d']
const MAX_BYTES = 65536

const PRIVATE_MODE = 'unifi-log-insight:shared-browser'
const transient = new Map()
const sensitive = new Set([
  'log-types', 'rule-action', 'direction', 'log-filters:v1', 'log-view-selection', 'rule-usage-filters', 'rule-usage-view-selection',
  'firewall-zone-pair', 'firewall-filters', 'firewall-expanded-groups', 'map-camera',
  'map-date-window', 'exclusion-selection', 'exclusion-default', 'exclusion-picker', 'exclusions-show-all',
].map(name => 'unifi-log-insight:' + name))
sensitive.add('flowview_filters')

export function sharedBrowser() {
  try { return localStorage.getItem(PRIVATE_MODE) === '1' } catch { return true }
}

export function clearTransientPreferences() { transient.clear() }

export function removePreference(key) {
  transient.delete(key)
  let removed = true
  try { localStorage.removeItem(key) } catch { removed = false }
  try { sessionStorage.removeItem(key) } catch { removed = false }
  return removed
}

export function setSharedBrowser(enabled) {
  let saved = true
  try { localStorage.setItem(PRIVATE_MODE, enabled ? '1' : '0') } catch { saved = false }
  transient.clear()
  if (enabled) {
    for (const key of sensitive) {
      if (!removePreference(key)) saved = false
    }
  }
  return saved
}

export function dismissed(key, value) {
  try {
    if (value !== undefined) sessionStorage.setItem(key, value)
    return sessionStorage.getItem(key)
  } catch { return null }
}

function store(key, raw) {
  if (sensitive.has(key) && sharedBrowser()) transient.set(key, raw)
  else localStorage.setItem(key, raw)
  return true
}

export function readPreference(key, fallback, validate = () => true) {
  try {
    const privateKey = sensitive.has(key) && sharedBrowser()
    let raw = privateKey ? transient.get(key) ?? null : localStorage.getItem(key)
    const migrate = !privateKey && raw === null
    if (migrate) raw = sessionStorage.getItem(key)
    if (raw === null || raw.length > MAX_BYTES) return fallback
    let value
    try { value = JSON.parse(raw) } catch { value = raw }
    if (!validate(value)) return fallback
    if (migrate && writePreference(key, value)) {
      try { sessionStorage.removeItem(key) } catch { /* storage can be unavailable */ }
    }
    return value
  } catch { return fallback }
}

export function writePreference(key, value) {
  try {
    const raw = JSON.stringify(value)
    if (raw === undefined || raw.length > MAX_BYTES) return false
    return store(key, raw)
  } catch { return false }
}

// Preserve the legacy string encoding used by theme and the shared time range.
export function writeTextPreference(key, value) {
  try {
    if (typeof value !== 'string' || value.length > MAX_BYTES) return false
    return store(key, value)
  } catch { return false }
}

export function readTimeRange() {
  return readPreference(TR_KEY, '24h', value => TIME_RANGES.includes(value))
}

export function writeTimeRange(value) {
  if (!TIME_RANGES.includes(value)) return false
  return writeTextPreference(TR_KEY, value)
}
