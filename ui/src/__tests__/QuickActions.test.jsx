import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import QuickActions, { isAddress } from '../components/QuickActions'

function open() {
  const onChoose = vi.fn()
  const onClose = vi.fn()
  render(<QuickActions onChoose={onChoose} onClose={onClose} />)
  const input = screen.getByRole('combobox')
  const search = value => fireEvent.change(input, { target: { value } })
  const key = (key, extra = {}) => fireEvent.keyDown(input, { key, ...extra })
  return { input, search, key, onChoose, onClose }
}

describe('Quick actions', () => {
  it('focuses search, wraps with the arrow keys, resets selection on search and dispatches Enter once', () => {
    const { input, search, key, onChoose } = open()
    const selected = () => screen.getByRole('option', { selected: true })
    expect(input).toHaveFocus()
    expect(selected()).toHaveTextContent('Search log messages')
    key('ArrowUp')
    expect(selected()).toHaveTextContent('Security and privacy')
    expect(input).toHaveAttribute('aria-activedescendant', selected().id)
    key('ArrowDown')
    key('ArrowDown')
    expect(selected()).toHaveTextContent('Find an IP or subnet')
    search('db timing')
    expect(selected()).toHaveTextContent('Request performance')
    key('Enter', { isComposing: true })
    key('Enter', { repeat: true })
    expect(onChoose).not.toHaveBeenCalled()
    key('Enter')
    expect(onChoose).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ tab: 'operations', panel: 'performance' }))
  })

  it('supports direct log and settings actions and native dialog cancellation', () => {
    const { search, onChoose, onClose } = open()
    for (const [label, action] of [
      ['DNS events', { filters: { log_type: 'dns' } }],
      ['Blocked traffic', { filters: { rule_action: 'block' } }],
      ['Find an IP or subnet', { focus: 'ip', tab: 'logs' }],
      ['Security and privacy', { settings: 'security' }],
    ]) {
      search(label)
      fireEvent.click(screen.getByRole('option', { selected: true }))
      expect(onChoose).toHaveBeenLastCalledWith(expect.objectContaining(action))
    }
    fireEvent(screen.getByRole('dialog'), new Event('cancel', { cancelable: true }))
    expect(onClose).toHaveBeenCalledOnce()
  })

  it('opens exact IPv4 or IPv6 addresses and valid prefixes in either endpoint', () => {
    const { search, key, onChoose } = open()
    for (const ip of ['192.0.2.5', '192.0.2.0/24', '192.0.2.1/32', '2001:db8::abcd', '2001:db8::/48', '::/0', '2001:db8::1/128']) {
      search('  ' + ip + ' ')
      expect(screen.getByRole('option')).toHaveTextContent('Find ' + ip)
      key('Enter')
      expect(onChoose).toHaveBeenLastCalledWith(expect.objectContaining({ filters: { ip } }))
    }
  })

  it('rejects ambiguous addresses and malformed prefixes without invoking a command', () => {
    expect(isAddress(null)).toBe(false)
    const { input, search, key, onChoose } = open()
    for (const value of ['192.0.2', '192.0.2.256', '192.0.2.01', '192.0.2.1/33', '192.0.2.1/-1', '192.0.2.1/00',
      '192.0.2.1/1/2', '192.0.2.1/','2001:db8::1/129', '2001:::db8', '[2001:db8::1]', 'test.example.test']) {
      search(value)
      expect(input).not.toHaveAttribute('aria-activedescendant')
      expect(screen.getByRole('status')).toHaveTextContent('No matching action')
      key('Enter')
    }
    expect(onChoose).not.toHaveBeenCalled()
  })
})
