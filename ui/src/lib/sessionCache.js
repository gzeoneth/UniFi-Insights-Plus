// Keep results and query parameters in this document only. Reading a hit never
// extends its lifetime. Limit cardinality even when users explore many hosts.
export const CACHE_TTL_MS = 10 * 60 * 1000
export const CACHE_LIMIT = 24
const entries = new Map()
let generation = 0
export const cacheGeneration = () => generation
export const cacheKey = (prefix, discriminator) => prefix + ':v1:' + discriminator

export function clearResultCache() {
  generation++
  entries.clear()
  try {
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const key = sessionStorage.key(i)
      if (/^(dashboard|sankey|zone-matrix|host-detail|ip-pairs):v1:/.test(key)) sessionStorage.removeItem(key)
    }
  } catch { /* Storage may be disabled in an embedded console. */ }
}

export function readCache(prefix, discriminator, maxAgeMs) {
  return readCacheEntry(prefix, discriminator, maxAgeMs)?.data ?? null
}

export function readCacheEntry(prefix, discriminator, maxAgeMs = CACHE_TTL_MS) {
  const key = cacheKey(prefix, discriminator)
  const entry = entries.get(key)
  if (!entry) return null
  const age = Date.now() - entry.fetchedAt
  entries.delete(key)
  if (age < 0 || age >= maxAgeMs) return null
  entries.set(key, entry)
  return entry
}

export function writeCache(prefix, discriminator, data, started = generation) {
  if (started !== generation) return
  const key = cacheKey(prefix, discriminator)
  entries.delete(key)
  entries.set(key, { fetchedAt: Date.now(), data })
  if (entries.size > CACHE_LIMIT) entries.delete(entries.keys().next().value)
}

export function removeCache(prefix, discriminator) {
  entries.delete(cacheKey(prefix, discriminator))
}
