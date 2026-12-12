// Passive, tab-local measurements. Never retain a URL, filter, request body,
// response object, Server-Timing description or error message.
export const TIMING_LIMIT = 60
const routes = new Map([
  ['/api/logs', 'Log stream'],
  ['/api/logs/batch', 'Event batch'],
  ['/api/logs/aggregate', 'Log groups'],
  ['/api/logs/exclusion-preview', 'Exclusion preview'],
  ['/api/stats', 'Dashboard'],
  ['/api/stats/overview', 'Overview'],
  ['/api/stats/charts', 'Charts'],
  ['/api/stats/tables', 'Rankings'],
  ['/api/stats/ip-pairs', 'IP pairs'],
  ['/api/security/summary', 'Security summary'],
  ['/api/flows/graph', 'Flow graph'],
  ['/api/flows/zone-matrix', 'Zone matrix'],
  ['/api/flows/host-detail', 'Host details'],
  ['/api/rules/usage', 'Rule usage'],
  ['/api/threats/geo', 'Threat map'],
])
const phases = new Set([
  'auth', 'pool_wait', 'query', 'commit', 'db_setup', 'audit', 'admission', 'headers',
  'stats_overview', 'stats_dimensions', 'stats_addresses', 'stats_threats', 'stats_charts',
  'analytics_setup', 'stats_validation', 'handler', 'db_hold',
])
const listeners = new Set()
let samples = []
let generation = 0
let id = 0

export function subscribeRequestTimings(listener) {
  listeners.add(listener)
  return () => listeners.delete(listener)
}

export function getRequestTimings() { return samples }

export function clearRequestTimings() {
  generation++
  samples = []
  listeners.forEach(listener => listener())
}

export function getTimingSummary(entries = samples) {
  const times = entries.map(row => row.elapsed).sort((a, b) => a - b)
  const count = times.length
  const middle = Math.floor(count / 2)
  return {
    count,
    errors: entries.filter(row => row.status >= 400).length,
    median: !count ? null : count % 2 ? times[middle] : (times[middle - 1] + times[middle]) / 2,
    slowest: times.at(-1) ?? null,
  }
}

function parseTimings(header) {
  const result = {}
  if (typeof header !== 'string' || header.length > 4096) return result
  // The receiver emits plain name;dur=milliseconds pairs. Ignore unrelated
  // proxy fields and anything quoted instead of interpreting arbitrary text.
  for (const field of header.split(',')) {
    const match = /^\s*([a-z_]+)\s*;\s*dur=(\d{1,9}(?:\.\d{1,6})?)\s*$/.exec(field)
    if (match && phases.has(match[1])) result[match[1]] = Number(match[2])
  }
  return result
}

function measure(category) {
  const started = performance.now()
  const active = generation
  return response => {
    if (active !== generation || !Number.isInteger(response?.status)
      || response.status < 100 || response.status > 599 || response.status === 401) return
    const elapsed = performance.now() - started
    if (!Number.isFinite(elapsed) || elapsed < 0) return
    const stages = parseTimings(response.headers?.get?.('Server-Timing'))
    const entry = { id: ++id, category, recordedAt: Date.now(), elapsed, status: response.status, stages }
    samples = [entry, ...samples.slice(0, TIMING_LIMIT - 1)]
    listeners.forEach(listener => listener())
  }
}

const ignore = () => {}
export function beginMeasurement(url) {
  if (typeof url !== 'string') return ignore
  const path = url.split('?', 1)[0]
  const category = routes.get(path) ?? (/^\/api\/logs\/\d+$/.test(path) ? 'Event details' : null)
  // The callback closes over the fixed label only. Unknown routes and health
  // polling generate no entries and cannot evict interactive measurements.
  return category ? measure(category) : ignore
}
