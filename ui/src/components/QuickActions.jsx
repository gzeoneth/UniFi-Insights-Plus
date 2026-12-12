import { useLayoutEffect, useRef, useState } from 'react'
import { Ban, Clock, Gauge, Globe2, ListTree, Search, Shield, X } from 'lucide-react'
import { TABS } from './ConsoleHeader'
import { isFlowHostIp } from '../lib/flowPreferences'
import './quickActions.css'

const choices = [
  { label: 'Search log messages', hint: '/', icon: Search, tab: 'logs', focus: 'search', keywords: 'raw text' },
  { label: 'Find an IP or subnet', hint: 'Logs', icon: Search, tab: 'logs', focus: 'ip', keywords: 'host address cidr' },
  { label: 'Blocked traffic', hint: 'Logs', icon: Ban, filters: { rule_action: 'block' }, keywords: 'firewall denied' },
  { label: 'DNS events', hint: 'Logs', icon: Globe2, filters: { log_type: 'dns' } },
  { label: 'Request performance', hint: 'Operations', icon: Gauge, tab: 'operations', panel: 'performance', keywords: 'db sql database timing latency speed' },
  ...TABS.map(({ id, label, icon }) => ({ label, icon, hint: 'Go to', tab: id })),
  { label: 'Collection health', hint: 'Operations', icon: Gauge, tab: 'operations', panel: 'health', keywords: 'ingest database' },
  { label: 'Rule usage', hint: 'Operations', icon: ListTree, tab: 'operations', panel: 'rules' },
  { label: 'Retention policy', hint: 'Operations', icon: Clock, tab: 'operations', panel: 'retention' },
  { label: 'Security and privacy', hint: 'Settings', icon: Shield, settings: 'security', keywords: 'shared browser login' },
]

export function isAddress(text) {
  if (typeof text !== 'string') return false
  const parts = text.split('/')
  if (!isFlowHostIp(parts[0])) return false
  if (parts.length === 1) return true
  return parts.length === 2 && /^(0|[1-9]\d{0,2})$/.test(parts[1]) && +parts[1] <= (parts[0].includes(':') ? 128 : 32)
}

export default function QuickActions({ onChoose, onClose }) {
  const dialog = useRef(null)
  const search = useRef(null)
  const [query, setQuery] = useState('')
  const [index, setIndex] = useState(0)
  const text = query.trim()
  const words = text.toLowerCase().split(/\s+/)
  const matches = isAddress(text)
    ? [{ label: 'Find ' + text, hint: 'Both endpoints', filters: { ip: text }, icon: Search }]
    : choices.filter(({ label, hint, keywords = '' }) =>
        words.every(word => [label, hint, keywords].join(' ').toLowerCase().includes(word)))

  useLayoutEffect(() => {
    const element = dialog.current
    if (element.showModal) element.showModal()
    else element.open = true
    search.current.focus()
    return () => element.close?.()
  }, [])
  useLayoutEffect(() => {
    dialog.current.querySelector('[aria-selected="true"]')?.scrollIntoView?.({ block: 'nearest' })
  }, [index, query])

  function keyDown(event) {
    if (event.nativeEvent.isComposing || !matches.length || (event.key === 'Enter' && event.repeat)) return
    if (event.key === 'Enter') onChoose(matches[index])
    else if (event.key === 'ArrowDown') setIndex((index + 1) % matches.length)
    else if (event.key === 'ArrowUp') setIndex((index + matches.length - 1) % matches.length)
    else return
    event.preventDefault()
  }

  return <dialog aria-label="Quick actions" ref={dialog} className="quick-actions"
    onCancel={e => { e.preventDefault(); onClose() }} onClick={e => { if (e.target === e.currentTarget) onClose() }}>
    <div className="quick-entry">
      <Search size={19} className="muted" aria-hidden="true" />
      <input ref={search} role="combobox" aria-label="Find a command or IP" aria-autocomplete="list"
        aria-expanded="true" aria-controls="quick-options" aria-activedescendant={matches.length ? 'quick-' + index : undefined}
        placeholder="Search actions or enter an IP…" autoComplete="off" autoCapitalize="none" spellCheck={false}
        value={query} maxLength={96} onChange={e => { setQuery(e.target.value); setIndex(0) }} onKeyDown={keyDown} />
      <button type="button" className="icon-button" aria-label="Close quick actions" onClick={onClose}><X size={18} /></button>
    </div>
    <ul role="listbox" id="quick-options" aria-label="Actions">
      {matches.map(({ label, hint, icon: Icon }, i) => (
        <li key={label} role="option" id={'quick-' + i} aria-selected={index === i}
          onClick={() => onChoose(matches[i])}>
          <Icon size={17} aria-hidden="true" /><span>{label}</span><small>{hint}</small>
        </li>
      ))}
    </ul>
    {!matches.length && <p role="status" className="muted px-5 pb-5">No matching action. Enter a full IPv4 or IPv6 address, optionally with a CIDR prefix.</p>}
    <footer><span>↑ ↓ Navigate</span><span>Enter Open</span><span>Esc Close</span></footer>
  </dialog>
}
