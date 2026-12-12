import { isPageVisible } from '../lib/pageVisibility'
import { useCallback, useEffect, useRef, useState } from 'react'

// A changed filter invalidates the response, but waits for the request to settle
// before starting another. Aborting fetch alone does not cancel a database query.
export default function useSerializedPoll({ params, fetcher, enabled = true, ready = true, intervalMs = 5000,
  cancelObsolete = false }) {
  const key = JSON.stringify(params)
  const latest = useRef(null)
  latest.current = { params, fetcher, enabled, ready, intervalMs, key }
  const state = useRef({ active: false, inflight: null, pending: null, timer: null, revision: 0 })
  const [result, setResult] = useState({ data: null, error: null, loading: true, key: null, loadedAt: null })
  const [visible, setVisible] = useState(isPageVisible)
  const pump = useRef(() => {})

  const request = useCallback((overrides = {}, { background = false } = {}) => {
    const s = state.current
    clearTimeout(s.timer)
    const current = latest.current
    s.pending = { params: { ...current.params, ...overrides }, key: current.key,
      revision: ++s.revision, background, explicit: !background || Object.keys(overrides).length > 0 }
    if (!background) setResult(previous => ({ ...previous, loading: true, error: null }))
    pump.current()
  }, [])

  pump.current = () => {
    const s = state.current
    if (!s.active || s.inflight || !latest.current.ready || !isPageVisible()) return
    const job = s.pending
    if (!job) return
    s.pending = null
    const controller = new AbortController()
    s.inflight = controller
    s.running = job
    const operation = (async () => latest.current.fetcher(job.params, { signal: controller.signal }))()
    operation
      .then(data => {
        if (s.active && job.revision === s.revision && job.key === latest.current.key) {
          setResult({ data, error: null, loading: false, key: job.key, loadedAt: new Date() })
        }
      }).catch(error => {
        if (s.active && job.revision === s.revision && job.key === latest.current.key && error.name !== 'AbortError') {
          setResult(previous => ({ ...previous, error, loading: false, key: job.key, failedParams: job.params,
            data: job.background && previous.key === job.key ? previous.data : null }))
        }
      }).finally(() => {
        if (s.inflight === controller) { s.inflight = null; s.running = null }
        if (!s.active) return
        if (s.pending) pump.current()
        else if (latest.current.enabled && latest.current.ready && isPageVisible()) {
          s.timer = setTimeout(() => request({}, { background: true }), latest.current.intervalMs)
        }
      })
  }

  useEffect(() => {
    const s = state.current
    s.active = true
    const onVisibility = () => {
      const nextVisible = isPageVisible()
      setVisible(nextVisible)
      clearTimeout(s.timer)
      if (!nextVisible && s.inflight) {
        // The API now cancels owned read leases on disconnect. Do not leave
        // a hidden wide-window view competing with the newly opened page.
        // Resume an interrupted user request (including exact counts and
        // cursor overrides) even when automatic refresh is switched off.
        // A newer filter change or a not-ready transition takes precedence.
        if (s.running.revision === s.revision && s.running.explicit && latest.current.ready) {
          s.pending = { ...s.running, revision: ++s.revision }
        } else if (!s.pending) {
          s.revision++
        }
        s.inflight.abort()
      }
      if (nextVisible) {
        if (s.pending) pump.current()
        else if (latest.current.enabled && latest.current.ready &&
          (!s.inflight || s.inflight.signal.aborted)) request({}, { background: true })
      }
    }
    document.addEventListener('visibilitychange', onVisibility)
    document.addEventListener('embedvisibilitychange', onVisibility)
    return () => {
      s.active = false
      s.revision++
      s.pending = null
      clearTimeout(s.timer)
      s.inflight?.abort()
      document.removeEventListener('visibilitychange', onVisibility)
      document.removeEventListener('embedvisibilitychange', onVisibility)
    }
  }, [request])

  useEffect(() => {
    if (cancelObsolete) state.current.inflight?.abort()
    if (ready) request()
    else {
      state.current.revision++
      state.current.pending = null
      clearTimeout(state.current.timer)
    }
  }, [key, ready, request, cancelObsolete])
  useEffect(() => {
    const s = state.current
    clearTimeout(s.timer)
    if (enabled && ready && !s.inflight && !s.pending && isPageVisible()) {
      s.timer = setTimeout(() => request({}, { background: true }), intervalMs)
    }
    return () => clearTimeout(s.timer)
  }, [enabled, ready, intervalMs, request])

  return { ...result, data: result.key === key ? result.data : null,
    error: result.key === key ? result.error : null, loadedAt: result.key === key ? result.loadedAt : null,
    loading: result.key !== key || result.loading, refresh: request, visible,
    retry: () => request(result.error && result.key === key ? result.failedParams : {}) }
}
