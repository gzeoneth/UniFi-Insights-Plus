import { useMemo } from 'react'
import { fetchStatsOverview, fetchStatsCharts, fetchStatsTables, fetchSecuritySummary } from '../api'
import { createRequestQueue } from '../lib/requestQueue'

// Include background refreshes in the same FIFO without changing tier loading
// states. Tier cleanup aborts queued jobs when the dashboard leaves the page.
export default function useDashboardFetchers() {
  return useMemo(() => {
    const enqueue = createRequestQueue()
    const wrap = (fetcher, bounds = false) => (timeRange, params, options = {}) =>
      enqueue(() => fetcher(timeRange, params, bounds ? { ...options, bounds } : options), options.signal)
    return {
      overview: wrap(fetchStatsOverview, true),
      charts: wrap(fetchStatsCharts, true),
      // Security always covers the whole range, even with a traffic profile.
      security: wrap((timeRange, _, options) => fetchSecuritySummary({ time_range: timeRange }, options)),
      tables: wrap(fetchStatsTables),
    }
  }, [])
}
