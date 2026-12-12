import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, fireEvent, render, screen } from '@testing-library/react'
import SettingsSecurity from '../components/SettingsSecurity'
import { fetchAuthStatus, fetchAuthMe, fetchProxyToken } from '../api'

vi.mock('../api', () => ({
  fetchAuthStatus: vi.fn(),
  fetchAuthMe: vi.fn(),
  fetchProxyToken: vi.fn(),
  authChangePassword: vi.fn(),
  authSetup: vi.fn(),
  updateSessionTtl: vi.fn(),
}))

beforeEach(() => {
  vi.clearAllMocks()
  fetchAuthMe.mockResolvedValue({ authenticated: true, username: 'test-admin', role: 'admin' })
  fetchProxyToken.mockResolvedValue({ token: 'synthetic-proxy-token' })
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('native HTTPS authentication settings', () => {
  it('allows first-user setup without a reverse proxy', async () => {
    fetchAuthStatus.mockResolvedValue({ is_https: true, proxy_trusted: false, has_admin: false, auth_enabled_effective: false })
    render(<SettingsSecurity />)
    expect(await screen.findByRole('button', { name: 'Enable Authentication' })).toBeInTheDocument()
    expect(screen.queryByText(/Enabling authentication requires HTTPS/)).not.toBeInTheDocument()
  })

  it('does not warn a direct HTTPS admin that proxy trust is required', async () => {
    fetchAuthStatus.mockResolvedValue({ is_https: true, proxy_trusted: false, has_admin: true, auth_enabled_effective: true })
    render(<SettingsSecurity />)
    expect(await screen.findByText(/Direct HTTPS connections do not need a proxy header/)).toBeInTheDocument()
    expect(screen.queryByText(/HTTPS is not verified/)).not.toBeInTheDocument()
  })

  it('keeps the warning when neither native nor trusted-proxy HTTPS is verified', async () => {
    fetchAuthStatus.mockResolvedValue({ is_https: false, proxy_trusted: false, has_admin: true, auth_enabled_effective: true })
    render(<SettingsSecurity />)
    expect(await screen.findByText(/HTTPS is not verified/)).toBeInTheDocument()
  })
})

describe('proxy setup', () => {
  const adminStatus = { is_https: true, proxy_trusted: false, has_admin: true, auth_enabled_effective: true }
  const reveal = () => screen.findByRole('button', { name: 'Reveal proxy token' })

  it('shows container instructions during setup without displaying legacy bootstrap values', async () => {
    fetchAuthStatus.mockResolvedValue({
      auth_enabled_effective: false, has_admin: false, is_https: false, proxy_token: 'legacy-example',
    })
    render(<SettingsSecurity />)
    expect(await screen.findByText(/docker compose -f compose.gzeon.yml exec insights/)).toBeInTheDocument()
    expect(screen.getByRole('switch', { name: 'Shared browser' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Reveal proxy token' })).toBeNull()
    expect(document.body).not.toHaveTextContent('legacy-example')
    expect(fetchProxyToken).not.toHaveBeenCalled()
  })

  it.each([
    { authenticated: true, role: 'viewer' },
    { authenticated: false, role: 'admin' },
    null,
  ])('does not offer a token without an authenticated administrator (%j)', async identity => {
    fetchAuthStatus.mockResolvedValue(adminStatus)
    fetchAuthMe.mockResolvedValue(identity)
    render(<SettingsSecurity />)
    expect(await screen.findByRole('switch', { name: 'Shared browser' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Reveal proxy token' })).toBeNull()
    expect(fetchProxyToken).not.toHaveBeenCalled()
  })

  it('loads only on request and clears all snippets on hide and timeout', async () => {
    fetchAuthStatus.mockResolvedValue(adminStatus)
    render(<SettingsSecurity />)
    const button = await reveal()
    expect(fetchProxyToken).not.toHaveBeenCalled()
    vi.useFakeTimers()
    await act(async () => { fireEvent.click(button) })
    expect(fetchProxyToken).toHaveBeenCalledTimes(1)
    expect(screen.getByText('synthetic-proxy-token')).toBeInTheDocument()
    expect(screen.getByText(/proxy_set_header/)).toBeInTheDocument()
    fireEvent.click(screen.getByRole('button', { name: 'Hide token' }))
    expect(document.body).not.toHaveTextContent('synthetic-proxy-token')
    await act(async () => { fireEvent.click(button) })
    act(() => vi.advanceTimersByTime(45000))
    expect(document.body).not.toHaveTextContent('synthetic-proxy-token')
    expect(fetchProxyToken).toHaveBeenCalledTimes(2)
  })

  it.each(['tab hidden', 'timeout', 'page closed', 'unmounted', 'cancelled'])('invalidates a pending reveal when %s', async event => {
    fetchAuthStatus.mockResolvedValue(adminStatus)
    let finish
    fetchProxyToken.mockImplementationOnce(() => new Promise(resolve => { finish = resolve }))
    const { unmount } = render(<SettingsSecurity />)
    const button = await reveal()
    vi.useFakeTimers()
    fireEvent.click(button)
    const { signal } = fetchProxyToken.mock.calls[0][0]
    expect(signal.aborted).toBe(false)
    if (event === 'timeout') act(() => vi.advanceTimersByTime(45000))
    if (event === 'unmounted') unmount()
    if (event === 'cancelled') fireEvent.click(screen.getByRole('button', { name: 'Cancel request' }))
    if (event === 'page closed') fireEvent(window, new Event('pagehide'))
    if (event === 'tab hidden') {
      vi.spyOn(document, 'hidden', 'get').mockReturnValue(true)
      fireEvent(document, new Event('visibilitychange'))
      vi.restoreAllMocks()
    }
    expect(signal.aborted).toBe(true)
    await act(async () => { finish({ token: 'delayed-value' }) })
    expect(document.body).not.toHaveTextContent('delayed-value')
  })

  it('keeps server details out of the message and permits a retry', async () => {
    fetchAuthStatus.mockResolvedValue(adminStatus)
    fetchProxyToken.mockRejectedValueOnce(new Error('example-internal-detail'))
    render(<SettingsSecurity />)
    fireEvent.click(await reveal())
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not retrieve')
    expect(document.body).not.toHaveTextContent('example-internal-detail')
    fireEvent.click(await reveal())
    expect(await screen.findByText('synthetic-proxy-token')).toBeInTheDocument()
    vi.spyOn(document, 'hidden', 'get').mockReturnValue(true)
    fireEvent(document, new Event('visibilitychange'))
    expect(document.body).not.toHaveTextContent('synthetic-proxy-token')
  })
})
