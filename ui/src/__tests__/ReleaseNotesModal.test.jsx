import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import ReleaseNotesModal from '../components/ReleaseNotesModal'
import Pagination from '../components/Pagination'
import SettingsOverlay from '../components/SettingsOverlay'

const version = '3.7.2-gzeon.1'
const latestRelease = { local: true, tag: 'v' + version, body: '## This release\n- Example change' }
const byName = name => screen.getByRole('button', { name })
const openHistory = () => fireEvent.click(byName('Load upstream history'))

beforeEach(() => {
  vi.stubGlobal('fetch', vi.fn())
})

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('installed release notes', () => {
  it('opens local notes from pagination without a remote check', async () => {
    render(<Pagination version={version} latestRelease={latestRelease} page={1} perPage={50} total={1} />)
    fireEvent.click(byName('Release notes'))
    expect(await screen.findByRole('dialog', { name: 'Release notes' })).toBeVisible()
    expect(screen.getByText('Example change')).toBeVisible()
    expect(fetch).not.toHaveBeenCalled()
    fireEvent.click(byName('Close release notes'))
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('keeps the settings sidebar available when closing a nested dialog', async () => {
    fetch.mockResolvedValue({ ok: true, json: async () => ({}) })
    render(<SettingsOverlay version={version} latestRelease={latestRelease} onClose={vi.fn()} />)
    fireEvent.click(byName('Open sidebar'))
    fireEvent.click(byName('Release notes'))
    const dialog = await screen.findByRole('dialog')
    fireEvent.keyDown(dialog, { key: 'Escape' })
    fireEvent(dialog, new Event('cancel', { bubbles: false, cancelable: true }))
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(byName('Close sidebar')).toBeVisible()
    expect(fetch.mock.calls.every(([url]) => url.startsWith('/api/'))).toBe(true)
  })

  it('only loads upstream app and extension history on request and renders text without remote markup', async () => {
    const markup = '<img src="https://example.test/image">'
    fetch.mockResolvedValue({ ok: true, json: async () => [
      { tag_name: 'v3.8.1', body: markup, html_url: 'https://example.test/ignored' },
      { tag_name: 'v3.7.2', body: 'Older release' },
      { tag_name: 'ext-v1.2.3', body: 'Extension update' },
      { tag_name: 'v3/invalid', body: 'Invalid tag' },
    ] })
    render(<ReleaseNotesModal currentVersion={version} latestRelease={latestRelease} onClose={vi.fn()} />)
    expect(fetch).not.toHaveBeenCalled()
    openHistory()
    expect(await screen.findByText(markup)).toBeVisible()
    expect(fetch).toHaveBeenCalledExactlyOnceWith(expect.stringMatching(/^https:\/\/api\.github\.com\//),
      expect.objectContaining({ credentials: 'omit', referrerPolicy: 'no-referrer' }))
    expect(screen.queryByRole('img')).toBeNull()
    expect(screen.queryByText('v3/invalid')).toBeNull()
    expect(screen.getByRole('link')).toHaveAttribute('href', 'https://github.com/jmasarweh/UniFi-Insights-Plus/releases/tag/v3.8.1')
    fireEvent.change(screen.getByLabelText('Upstream version'), { target: { value: 'v3.7.2' } })
    expect(screen.getByText('Older release')).toBeVisible()
    fireEvent.click(byName('Extension'))
    expect(screen.getByText('Extension update')).toBeVisible()
    fireEvent.click(byName('This build'))
    expect(screen.getByText('Example change')).toBeVisible()
    expect(fetch).toHaveBeenCalledOnce()
  })

  it('keeps local notes on network failure, allows retry and cancels pending history on close', async () => {
    fetch.mockResolvedValueOnce({ ok: false }).mockImplementationOnce(() => new Promise(() => {}))
    const { unmount } = render(<ReleaseNotesModal latestRelease={latestRelease} onClose={vi.fn()} />)
    openHistory()
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load upstream releases')
    expect(screen.getByText('Example change')).toBeVisible()
    fireEvent.click(byName('Retry upstream history'))
    expect(byName('Loading releases…')).toBeDisabled()
    const signal = fetch.mock.lastCall[1].signal
    unmount()
    expect(signal.aborted).toBe(true)
  })
})
