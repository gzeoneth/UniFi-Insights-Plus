import { useState } from 'react'
import useSerializedPoll from './useSerializedPoll'
import { cacheGeneration, readCacheEntry, removeCache, writeCache, CACHE_TTL_MS } from '../lib/sessionCache'

// Read cached results only when a request is due, never during rendering.
// Revisiting a cached range must not reset its lifetime to another ten minutes.
export default function useDashboardTier(tier, timeRange, excludeGroups, fetcher,
  { ready = true, cache = true } = {}) {
  const discriminator = `${tier}:${timeRange}:${excludeGroups || ''}`
  const [intervalMs, setIntervalMs] = useState(CACHE_TTL_MS)
  const [refreshing, setRefreshing] = useState(false)
  const poll = useSerializedPoll({
    params: { tier, timeRange, excludeGroups },
    ready,
    cancelObsolete: true,
    intervalMs,
    fetcher: async (params, options) => {
      // A failed or interrupted manual refresh must not become a fresh
      // cache hit when the user returns to the browser tab.
      if (cache && params.force) removeCache('dashboard', discriminator)
      const hit = cache && !params.force && readCacheEntry('dashboard', discriminator)
      if (hit?.data) {
        setIntervalMs(Math.max(1, CACHE_TTL_MS - (Date.now() - hit.fetchedAt)))
        return hit
      }
      setIntervalMs(CACHE_TTL_MS)
      setRefreshing(true)
      try {
        const started = cacheGeneration()
        const data = await fetcher(params.timeRange, { exclude_groups: params.excludeGroups }, options)
        if (!data || typeof data !== 'object' || Array.isArray(data)) throw new Error('Invalid dashboard response')
        if (cache && !options.signal.aborted) writeCache('dashboard', discriminator, data, started)
        return { data, fetchedAt: Date.now() }
      } finally {
        setRefreshing(false)
      }
    },
  })
  const data = poll.data?.data ?? null
  return {
    data, loading: poll.loading, refreshing, fetchedAt: poll.data?.fetchedAt,
    refresh: () => poll.refresh({ force: true }, { background: !!data }),
    status: poll.error ? (data ? 'stale' : 'error') : data ? 'loaded' : 'loading',
  }
}
