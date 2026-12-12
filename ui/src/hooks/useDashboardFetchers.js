import { useMemo } from 'react'
import { fetchStatsOverview, fetchStatsTables, fetchSecuritySummary } from '../api'
import { createRequestQueue } from '../lib/requestQueue'

// Reject an incomplete response before it can replace a coherent cached view.
// An older API can accept the query while silently omitting the chart fields.
async function fetchTraffic(timeRange, params, options) {
  const data = await fetchStatsOverview(timeRange, { ...params, include_charts: true }, { ...options, bounds: true })
  const charts = data?.charts
  if (!Number.isFinite(Date.parse(data?.time_from)) || charts?.time_from !== data.time_from ||
      !Array.isArray(charts.logs_over_time) || !Array.isArray(charts.traffic_by_action) ||
      !Number.isSafeInteger(data.total) || charts.logs_over_time.reduce((n, row) => n + row.count, 0) !== data.total) {
    throw new Error('Invalid dashboard snapshot')
  }
  return data
}

// Include background refreshes in the same FIFO without changing tier loading
// states. Tier cleanup aborts queued jobs when the dashboard leaves the page.
export default function useDashboardFetchers() {
  return useMemo(() => {
    const enqueue = createRequestQueue()
    const wrap = fetcher => (timeRange, params, options = {}) =>
      enqueue(() => fetcher(timeRange, params, options), options.signal)
    return {
      traffic: wrap(fetchTraffic),
      // Security always covers the whole range, even with a traffic profile.
      security: wrap((timeRange, _, options) => fetchSecuritySummary({ time_range: timeRange }, options)),
      tables: wrap(fetchStatsTables),
    }
  }, [])
}
