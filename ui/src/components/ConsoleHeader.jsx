import { useState, useEffect, useRef } from 'react'
import {
  Activity, ChartNoAxesCombined, ChevronDown, Globe2, ListFilter, LogOut,
  Moon, Network, Search, Settings, Sun, TriangleAlert,
} from 'lucide-react'
import { collectionStatus } from '../lib/collectionStatus'
import ExclusionProfiles from './ExclusionProfiles'

export const TABS = [
  { id: 'logs', label: 'Log Stream', shortLabel: 'Logs', icon: ListFilter },
  { id: 'flow-view', label: 'Flow View', shortLabel: 'Flows', icon: Network },
  { id: 'threat-map', label: 'Threat Map', shortLabel: 'Map', icon: Globe2 },
  { id: 'dashboard', label: 'Dashboard', shortLabel: 'Dashboard', icon: ChartNoAxesCombined },
  { id: 'operations', label: 'Operations', shortLabel: 'Ops', icon: Activity },
]

export function Brand() {
  return <div className="brand" aria-label="Insights Plus">
    <span className="brand-icon"><Activity size={21} strokeWidth={2.3} aria-hidden="true" /></span>
    <span className="brand-name">Insights <span>Plus</span></span>
  </div>
}

const dateFormat = new Intl.DateTimeFormat('en-GB', {
  day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit',
})
function shortDate(input) {
  if (!input) return '—'
  const date = new Date(input)
  return Number.isFinite(+date) ? dateFormat.format(date) : '—'
}

function SystemStatus({ health, failed, onOperations, onPerformance }) {
  const [open, setOpen] = useState(false)
  const ref = useRef(null)
  const toggle = useRef(null)
  useEffect(() => {
    if (!open) return
    const outside = e => { if (!ref.current.contains(e.target)) setOpen(false) }
    document.addEventListener('pointerdown', outside)
    document.addEventListener('focusin', outside)
    return () => {
      document.removeEventListener('pointerdown', outside)
      document.removeEventListener('focusin', outside)
    }
  }, [open])

  const collection = collectionStatus(health?.ingestion)
  const drops = health?.ingestion?.stats?.dropped
  const abuse = health?.abuseipdb
  const paused = abuse?.paused_until * 1000 > Date.now()
  const reset = Number(abuse?.reset_at) > 1e9 ? Number(abuse.reset_at) * 1000 : abuse?.reset_at
  const unavailable = failed || (health && health.status !== 'ok')
  const feed = unavailable || ['error', 'stalled', 'unknown'].includes(collection.receiverState) ? null : collection.feedAlerts[0]
  const title = unavailable ? 'API/database health check failed.'
    : !health ? 'Checking system status…'
    : feed ? feed.detail
    : drops > 0 ? 'Known collection loss was reported during this receiver session. This does not establish a current outage.'
    : collection.attentionRequired ? 'Collection needs attention. Open Operations for details.'
    : 'API/database reachable. This does not confirm complete log collection.'
  const indicator = unavailable ? 'bg-red-400' : !health ? 'bg-gray-400'
    : collection.attentionRequired ? 'bg-amber-400' : 'bg-emerald-400'
  const notice = feed ? feed.label
    : drops > 0 ? `Collection loss: ${drops.toLocaleString()}`
    : collection.attentionRequired ? 'Collection needs attention'
    : collection.processing ? 'Processing recent events' : null
  const openOperations = () => { setOpen(false); onOperations() }

  return <>
    <span className="sr-only" aria-live="polite">{feed?.detail}</span>
    {notice && <button type="button" onClick={openOperations} aria-label={notice} title={notice}
      className={collection.attentionRequired ? 'collector-alert text-amber-300' : 'collector-processing'}>
      {collection.attentionRequired ? <TriangleAlert size={16} aria-hidden="true" /> : <Activity size={15} aria-hidden="true" />}
      <span>{feed ? feed.label : drops > 0 ? `${drops.toLocaleString()} dropped` : collection.processing && !collection.attentionRequired ? 'Processing' : 'Check receiver'}</span>
    </button>}
    <div ref={ref} className="status-menu" onKeyDown={e => {
      if (e.key === 'Escape' && open) { setOpen(false); toggle.current.focus() }
    }}>
      <button ref={toggle} type="button" className="status-toggle" aria-label="System status"
        title={title} aria-expanded={open} onClick={() => setOpen(value => !value)}>
        <span className={`status-dot ${indicator}`} />
        <span className="status-text">{unavailable ? 'Unavailable' : !health ? 'Checking' : 'System'}</span>
        <ChevronDown size={13} />
      </button>
      {open && <section className="console-popover" aria-label="System status details">
        <h2>System status</h2>
        <p className="muted">{title}</p>
        {health && <>
          <dl className="status-list">
            <div><dt>API &amp; database</dt><dd>{unavailable ? 'Unavailable' : 'Reachable'}</dd></div>
            <div><dt>Receiver</dt><dd className="capitalize">{failed ? 'Unknown' : collection.receiverState}</dd></div>
            {feed && <div><dt>Gateway feeds</dt><dd className="text-amber-300">{feed.label}</dd></div>}
            {drops > 0 && <div><dt>Session drops</dt><dd className="text-amber-300">{drops.toLocaleString()}</dd></div>}
            <div><dt>Estimated logs</dt><dd>{health.total_logs?.toLocaleString() ?? '—'}</dd></div>
            <div><dt>AbuseIPDB used</dt><dd>{paused ? 'Paused' : abuse?.limit != null && abuse?.remaining != null
              ? `${(abuse.limit - abuse.remaining).toLocaleString()} / ${abuse.limit.toLocaleString()}` : '—'}</dd></div>
            <div><dt>{paused ? 'Resumes' : 'Quota resets'}</dt><dd>{shortDate(paused ? abuse.paused_until * 1000 : reset)}</dd></div>
            <div><dt>MaxMind updated</dt><dd>{shortDate(health.maxmind_last_update)}</dd></div>
            <div><dt>Next update</dt><dd>{shortDate(health.maxmind_next_update)}</dd></div>
          </dl>
          {failed && <p className="text-amber-300">Values reflect the last successful check.</p>}
        </>}
        <button className="console-button w-full" onClick={openOperations}>Open collection health</button>
        <button className="console-button w-full mt-2" onClick={() => { setOpen(false); onPerformance() }}>View request performance</button>
      </section>}
    </div>
  </>
}

export default function ConsoleHeader({ activeTab, navigate, health, failed, theme, toggleTheme, logout, settings, embedded, openActions }) {
  const switchTheme = theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'
  return <header className="console-header">
    {!embedded && <Brand />}
    <nav className="console-tabs" aria-label="Primary">
      {TABS.map(({ id, label, shortLabel, icon: Icon }) => <button key={id}
        aria-current={activeTab === id ? 'page' : undefined}
        aria-label={label} title={label} onClick={() => navigate(id)}>
        <Icon size={17} aria-hidden="true" />
        <span className="tab-full">{label}</span><span className="tab-short">{shortLabel}</span>
      </button>)}
    </nav>
    <div className="console-actions">
      <button className="icon-button quick-open" onClick={openActions} aria-label="Quick actions" aria-haspopup="dialog"
        aria-keyshortcuts="Control+k Meta+k" title="Quick actions (Ctrl or ⌘ K)"><Search size={17} />
        <kbd>{/Mac|iPad|iPhone/.test(navigator.platform) ? '⌘ K' : 'Ctrl K'}</kbd>
      </button>
      <ExclusionProfiles activeTab={activeTab} />
      <SystemStatus health={health} failed={failed} onPerformance={() => navigate('operations', 'performance')} onOperations={() => navigate('operations', true)} />
      <span className="action-divider" />
      <button className="icon-button" title={switchTheme} aria-label={switchTheme} onClick={toggleTheme}>
        {theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}
      </button>
      <button className="icon-button" title="Settings" aria-label="Settings" onClick={settings}><Settings size={18} /></button>
      {logout && <button className="icon-button" title="Sign Out" aria-label="Sign Out" onClick={logout}><LogOut size={17} /></button>}
    </div>
  </header>
}
