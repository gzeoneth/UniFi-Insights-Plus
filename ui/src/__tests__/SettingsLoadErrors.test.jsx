import { describe, expect, it, vi, beforeEach } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import SettingsUserInterface from '../components/SettingsUserInterface'
import SettingsMCP from '../components/SettingsMCP'
import SettingsSecurity from '../components/SettingsSecurity'
import {
  fetchAuthMe, fetchAuthStatus, fetchApiTokens, fetchMcpScopes, fetchMcpSettings,
  fetchUiSettings, updateUiSettings,
} from '../api'

vi.mock('../api', () => ({
  fetchAuthMe: vi.fn(), fetchAuthStatus: vi.fn(),
  fetchApiTokens: vi.fn(), fetchMcpScopes: vi.fn(), fetchMcpSettings: vi.fn(),
  fetchUiSettings: vi.fn(), updateUiSettings: vi.fn(),
}))

const retry = () => fireEvent.click(screen.getByRole('button', { name: 'Retry' }))

beforeEach(() => {
  vi.resetAllMocks()
  localStorage.clear()
})

describe('settings read errors', () => {
  it('does not offer default values on failure and saves only changed display preferences', async () => {
    fetchUiSettings.mockRejectedValueOnce(new Error('offline')).mockResolvedValue({
      ui_theme: 'dark', ui_country_display: 'flag_name', wifi_processing_enabled: false,
      system_processing_enabled: true, ui_block_highlight: 'on',
    })
    render(<SettingsUserInterface />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load display preferences')
    expect(screen.queryByRole('button', { name: 'Save' })).toBeNull()
    retry()
    fireEvent.click(await screen.findByLabelText('Flag Only'))
    fireEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(updateUiSettings).toHaveBeenCalledWith({ ui_country_display: 'flag_only' }))
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('reports MCP load errors and lets the user retry', async () => {
    fetchApiTokens.mockResolvedValue({ tokens: [] })
    fetchMcpSettings.mockResolvedValue({ enabled: false, audit_enabled: false, audit_retention_days: 10 })
    fetchMcpScopes.mockRejectedValueOnce(new Error('offline')).mockResolvedValue({ scopes: [] })
    render(<SettingsMCP />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load MCP settings')
    retry()
    expect(await screen.findByText('Enable MCP')).toBeInTheDocument()
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('distinguishes unknown authentication status from disabled authentication', async () => {
    fetchAuthMe.mockResolvedValue({ authenticated: false })
    fetchAuthStatus.mockRejectedValueOnce(new Error('offline')).mockResolvedValue({ auth_enabled_effective: false, has_admin: true })
    render(<SettingsSecurity />)
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not verify authentication status')
    expect(screen.queryByText('Authentication disabled')).toBeNull()
    retry()
    expect(await screen.findByText('Authentication disabled')).toBeInTheDocument()
  })
})
