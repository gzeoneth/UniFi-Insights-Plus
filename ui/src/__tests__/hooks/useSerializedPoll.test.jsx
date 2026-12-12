import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import useSerializedPoll from '../../hooks/useSerializedPoll'
import { setEmbedVisible } from '../../lib/pageVisibility'

beforeEach(() => {
  vi.useFakeTimers()
  Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'visible' })
})
afterEach(() => { cleanup(); setEmbedVisible(true); vi.useRealTimers() })

it('resumes interrupted one-shot reads exactly once with their original overrides', async () => {
  const fetcher = vi.fn().mockResolvedValueOnce(1).mockImplementationOnce((_, { signal }) =>
    new Promise((resolve, reject) => signal.addEventListener('abort', () => reject(new DOMException('', 'AbortError')))))
    .mockResolvedValueOnce(2)
  const { result } = renderHook(() => useSerializedPoll({ params: { page: 1 }, enabled: false, fetcher }))
  await act(async () => {})
  act(() => result.current.refresh({ cursor: 'frozen', count_mode: 'exact' }))
  await act(async () => setEmbedVisible(false))
  expect(result.current.visible).toBe(false)
  await act(() => vi.advanceTimersByTimeAsync(30000))
  expect(fetcher).toHaveBeenCalledTimes(2)
  await act(async () => setEmbedVisible(true))
  expect(result.current.data).toEqual(2)
  expect(fetcher.mock.lastCall[0]).toEqual({ page: 1, cursor: 'frozen', count_mode: 'exact' })
  await act(() => vi.advanceTimersByTimeAsync(30000))
  expect(fetcher).toHaveBeenCalledTimes(3)
})

it('keeps only the latest query while an embedding tab is hidden', async () => {
  const fetcher = vi.fn().mockResolvedValue({})
  setEmbedVisible(false)
  const view = renderHook(page => useSerializedPoll({ params: { page }, fetcher }), { initialProps: 1 })
  view.rerender(2)
  view.rerender(3)
  await act(() => vi.advanceTimersByTimeAsync(30000))
  expect(fetcher).not.toHaveBeenCalled()
  await act(async () => setEmbedVisible(true))
  expect(fetcher).toHaveBeenCalledOnce()
  expect(fetcher.mock.lastCall[0]).toEqual({ page: 3 })
  await act(() => vi.advanceTimersByTimeAsync(5000))
  expect(fetcher).toHaveBeenCalledTimes(2)
})
