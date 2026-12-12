import { act, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { beforeEach, expect, it, vi } from 'vitest'
import DateRangePicker from '../components/DateRangePicker'
import Login from '../components/Login'
import Operations from '../components/Operations'
import ExclusionProfiles, { EXCLUSION_DEFAULT_KEY, ExclusionProfileProvider, ProfileGate, useExclusionProfile } from '../components/ExclusionProfiles'
import { apiFetch, fetchSavedViews } from '../api'

vi.mock('../api', async original => ({ ...await original(),
  apiFetch: vi.fn(), fetchSavedViews: vi.fn(), authLogin: vi.fn(),
}))
beforeEach(() => { vi.clearAllMocks(); localStorage.clear(); sessionStorage.clear() })

it('opens a saved custom range at its actual times and includes the whole final minute', async () => {
  const onApply = vi.fn()
  render(<DateRangePicker isActive timeFrom="2026-01-10T10:10:00" timeTo="2026-01-10T11:30:00" onApply={onApply} />)
  const button = screen.getByLabelText('Custom date range')
  button.focus()
  fireEvent.click(button)
  expect(screen.getByLabelText('From')).toHaveValue('10:10')
  expect(screen.getByLabelText('To')).toHaveValue('11:30')
  fireEvent.change(screen.getByLabelText('From'), { target: { value: '11:30' } })
  fireEvent.click(screen.getByRole('button', { name: 'Apply' }))
  expect(onApply).toHaveBeenCalledWith({
    time_from: new Date('2026-01-10T11:30:00').toISOString(),
    time_to: new Date('2026-01-10T11:30:59').toISOString().replace('.000Z', '.999999Z'),
  })
  expect(button).toHaveFocus()
})

it('does not enable login without a verified HTTPS connection', () => {
  render(<Login isHttps={false} />)
  expect(screen.getByRole('alert')).toHaveTextContent('HTTPS')
  expect(screen.getByLabelText('Username')).toBeDisabled()
  expect(screen.getByRole('button', { name: 'Sign in' })).toBeDisabled()
})

it('opens health without a rule query or a second database summary request', async () => {
  apiFetch.mockResolvedValue({ status: 'fresh', state: 'ready' })
  render(<Operations databasePoll={{ data: { status: 'ok' } }} />)
  await screen.findByText('Incoming rate')
  expect(apiFetch).toHaveBeenCalledOnce()
  expect(apiFetch.mock.calls[0][0]).toBe('/api/health/ingest')
  apiFetch.mockResolvedValue({ data: [] })
  fetchSavedViews.mockResolvedValue({ views: [] })
  fireEvent.click(screen.getByRole('button', { name: 'Rule usage' }))
  await waitFor(() => expect(apiFetch.mock.lastCall[0]).toContain('/api/rules/usage?'))
})

it('never mounts a broad view while a saved profile is unresolved, and lets the user opt out', async () => {
  localStorage.setItem(EXCLUSION_DEFAULT_KEY, '1')
  let resolve
  fetchSavedViews.mockImplementationOnce(() => new Promise(done => { resolve = done }))
  const mounted = vi.fn()
  function View() {
    mounted(useExclusionProfile().excludeGroups)
    return <p>Events</p>
  }
  render(<ExclusionProfileProvider>
    <ExclusionProfiles activeTab="logs" /><ProfileGate activeTab="logs"><View /></ProfileGate>
  </ExclusionProfileProvider>)
  expect(mounted).not.toHaveBeenCalled()
  fireEvent.click(screen.getByRole('button', { name: 'Continue without exclusions' }))
  expect(screen.getByText('Events')).toBeVisible()
  await act(async () => resolve({ views: [{ id: 1, name: 'Example', filters: { view_type: 'exclusions',
    exclude_groups: [{ conditions: [{ field: 'hostname_exact', operator: 'include', value: 'gateway.example.test' }] }] } }] }))
  expect(mounted.mock.calls.every(([value]) => value === null)).toBe(true)
})
