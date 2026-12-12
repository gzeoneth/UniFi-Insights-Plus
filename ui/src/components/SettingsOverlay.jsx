import { lazy, useState, useEffect } from 'react'
import { Blocks, Braces, Cable, Database, ExternalLink, LockKeyhole, Menu, Monitor, Network, Shield, X } from 'lucide-react'
import { Brand } from './ConsoleHeader'
import ViewBoundary from './ViewBoundary'
import { fetchConfig, fetchUniFiSettings, fetchUniFiNetworkConfig } from '../api'
import SettingsWanNetworks from './SettingsWanNetworks'
import ReleaseNotesModal, { isNewerVersion } from './ReleaseNotesModal'
import { readPreference, writePreference } from '../lib/preferences'

const SettingsFirewall = lazy(() => import('./SettingsFirewall'))
const SettingsDataBackups = lazy(() => import('./SettingsDataBackups'))
const SettingsUserInterface = lazy(() => import('./SettingsUserInterface'))
const SettingsMCP = lazy(() => import('./SettingsMCP'))
const SettingsSecurity = lazy(() => import('./SettingsSecurity'))
const SettingsAPI = lazy(() => import('./SettingsAPI'))
const SettingsIntegrations = lazy(() => import('./SettingsIntegrations'))
const SetupWizard = lazy(() => import('./SetupWizard'))

function getVlanId(iface) {
  if (iface === 'br0') return 1
  const match = iface.match(/^br(\d+)$/)
  return match ? parseInt(match[1]) : null
}

const BASE_SECTIONS = [
  { id: 'wan-networks', label: 'WAN & Networks', icon: Network },
  { id: 'firewall', label: 'Firewall', icon: Shield },
  { id: 'integrations', label: 'Integrations', icon: Blocks, badge: 'Beta' },
  { id: 'data-backups', label: 'Data & Backups', icon: Database },
  { id: 'user-interface', label: 'User Interface', icon: Monitor },
  { id: 'security', label: 'Security', icon: LockKeyhole },
  { id: 'api', label: 'API', icon: Braces },
  { id: 'mcp', label: 'MCP', icon: Cable },
]

export default function SettingsOverlay({ onClose, startInReconfig, initialSection, unlabeledVpn = [], onVpnSaved: onVpnSavedApp, version, latestRelease, totalLogs, storage, onAuthEnabled, onUiSettingsChanged }) {
  const [config, setConfig] = useState(null)
  const [unifiSettings, setUnifiSettings] = useState(null)
  const [netConfig, setNetConfig] = useState(null)
  const [activeSection, setActiveSection] = useState(() => initialSection || readPreference(
    'unifi-log-insight:settings-section', 'wan-networks', value => BASE_SECTIONS.some(section => section.id === value)))
  useEffect(() => { writePreference('unifi-log-insight:settings-section', activeSection) }, [activeSection])
  const [reconfigMode, setReconfigMode] = useState(!!startInReconfig)
  const [wizardPath, setWizardPath] = useState(null)
  const [showNotes, setShowNotes] = useState(false)
  const [sidebarOpen, setSidebarOpen] = useState(false)
  const outdated = latestRelease && isNewerVersion(latestRelease.tag, version)

  const [reload, setReload] = useState(0)
  const [loadError, setLoadError] = useState('')
  const needsNetwork = !reconfigMode && ['wan-networks', 'firewall'].includes(activeSection)
  useEffect(() => {
    if (!needsNetwork) return
    let disposed = false
    setLoadError('')
    const load = async () => {
      try {
        const [cfg, settings] = await Promise.all([fetchConfig(), fetchUniFiSettings()])
        if (disposed) return
        setConfig(cfg)
        setUnifiSettings(settings)
        setNetConfig(null)
        if (settings?.enabled && activeSection === 'wan-networks') {
          const networks = await fetchUniFiNetworkConfig()
          if (!disposed) setNetConfig(networks)
        }
      } catch {
        if (!disposed) setLoadError('Could not refresh network settings. Live values may be unavailable.')
      }
    }
    load()
    return () => { disposed = true }
  }, [activeSection, needsNetwork, reload])

  // Close mobile sidebar on Escape
  useEffect(() => {
    if (!sidebarOpen) return
    const handleKeyDown = (e) => {
      if (e.key === 'Escape') setSidebarOpen(false)
    }
    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [sidebarOpen])

  const sections = BASE_SECTIONS

  const savedWanInterfaces = config?.wan_interfaces || []
  const labels = config?.interface_labels || {}
  const unifiEnabled = unifiSettings?.enabled

  // Build WAN cards from ALL live WAN data (includes inactive WANs like WAN2)
  // Fall back to saved config if live data isn't available
  const liveWans = netConfig?.wan_interfaces || []

  const wanCards = liveWans.length > 0
    ? liveWans.map(w => ({
        iface: w.physical_interface,
        name: w.name,
        wanIp: w.wan_ip || null,
        tunnelIp: w.tunnel_ip || null,
        active: w.active,
        type: w.type || null,
      }))
    : savedWanInterfaces.map(iface => ({
        iface,
        name: labels[iface] || iface,
        wanIp: (config?.wan_ip_by_iface || {})[iface] || null,
        active: null,
        type: null,
      }))

  // Network cards: only bridge interfaces (br*) belong in network segments
  const byInterface = new Map((netConfig?.networks || []).map(net => [net.interface, net]))
  const networkCards = Object.entries(labels)
    .filter(([iface]) => iface.startsWith('br'))
    .map(([iface, label]) => {
      const live = byInterface.get(iface)
      return {
        iface,
        label,
        vlanId: live?.vlan ?? getVlanId(iface),
        subnet: live?.ip_subnet || null,
      }
    })

  const handleRestartWizard = () => {
    setReconfigMode(true)
    setWizardPath(null)
    setActiveSection('wan-networks')
  }

  return (
    <div className="fixed inset-0 z-50 flex flex-col settings-page">
      <header className="settings-header">
        <button type="button" onClick={() => setSidebarOpen(v => !v)}
          className="icon-button settings-menu-trigger" aria-label={sidebarOpen ? 'Close sidebar' : 'Open sidebar'}
          aria-expanded={sidebarOpen}><Menu size={19} /></button>
        <div className="hidden md:flex"><Brand /></div>
        <span className="truncate text-sm">
          <span className="hidden md:inline muted">Settings &nbsp; / &nbsp; </span>
          {reconfigMode ? 'Reconfigure' : sections.find(s => s.id === activeSection)?.label}
          {reconfigMode && wizardPath && <span className="muted">{wizardPath === 'unifi_api' ? ' / UniFi API' : ' / Log detection'}</span>}
        </span>
        <div className="ml-auto flex items-center gap-3">
          <a href="https://insightsplus.dev/docs" target="_blank" rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-sm muted" aria-label="Documentation">
            Docs <ExternalLink size={13} />
          </a>
          <button type="button" onClick={onClose} className="icon-button" aria-label="Close settings"><X size={19} /></button>
        </div>
      </header>

      {/* Sidebar + Content */}
      <main className="flex-1 flex overflow-hidden relative">
        {/* Mobile sidebar backdrop */}
        {sidebarOpen && (
          <div className="md:hidden fixed inset-0 z-40 bg-black/50" role="presentation" aria-hidden="true" onClick={() => setSidebarOpen(false)} />
        )}

        {/* Sidebar — always visible on desktop, slide-over on mobile */}
        <nav aria-label="Settings" className={`settings-sidebar ${sidebarOpen ? 'open' : ''}`}>
          {sections.map(({ id, icon: Icon, label, badge }) => (
            <button key={id} aria-current={activeSection === id ? 'page' : undefined}
              onClick={() => {
                if (reconfigMode) { setReconfigMode(false); setWizardPath(null) }
                setActiveSection(id)
                setSidebarOpen(false)
              }}>
              <Icon size={17} />{label}
              {badge && <span className="text-xs muted">{badge}</span>}
            </button>
          ))}
          {version && (
            <div className="mt-auto border-t border-gray-800 flex items-center justify-center h-[42px]">
              <div className="flex items-center gap-1.5">
                <span className={`text-sm ${outdated ? 'text-amber-400' : 'text-gray-400'}`}>v{version}</span>
                {outdated ? (
                  <button
                    onClick={() => setShowNotes(true)}
                    className="flex items-center gap-1 text-sm text-amber-400 hover:text-amber-300 transition-colors"
                    title={`Update available: ${latestRelease.tag}`}
                  >
                    <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor" className="w-3 h-3">
                      <path fillRule="evenodd" d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495zM10 5a.75.75 0 01.75.75v3.5a.75.75 0 01-1.5 0v-3.5A.75.75 0 0110 5zm0 9a1 1 0 100-2 1 1 0 000 2z" clipRule="evenodd" />
                    </svg>
                    Update available
                  </button>
                ) : latestRelease?.body && (
                  <button
                    onClick={() => setShowNotes(true)}
                    className="text-sm text-gray-500 hover:text-gray-200 transition-colors"
                  >
                    - Release Notes
                  </button>
                )}
              </div>
            </div>
          )}
        </nav>

        {/* Content */}
        <div key={activeSection} className="flex-1 min-w-0 overflow-y-auto py-4 px-3 md:py-8 md:px-6 settings-content">
          <div className="max-w-6xl mx-auto">
            {needsNetwork && loadError && <p role="alert" className="text-amber-300 text-sm mb-3">
              {loadError} <button className="underline" onClick={() => setReload(n => n + 1)}>Retry</button>
            </p>}
            <ViewBoundary>
            {needsNetwork && !config ? (!loadError && <p role="status" className="text-sm muted">Loading network settings…</p>) : reconfigMode ? (
              <SetupWizard
                embedded
                reconfigMode
                onComplete={() => {
                  setReconfigMode(false)
                  setWizardPath(null)
                  setConfig(null)
                }}
                onCancel={() => { setReconfigMode(false); setWizardPath(null) }}
                onPathChange={setWizardPath}
              />
            ) : (
              <>
                {activeSection === 'wan-networks' && (
                  <SettingsWanNetworks
                    unifiEnabled={unifiEnabled}
                    unifiSettings={unifiSettings}
                    wanCards={wanCards}
                    networkCards={networkCards}
                    onRestartWizard={handleRestartWizard}
                    vpnNetworks={config?.vpn_networks || {}}
                    interfaceLabels={config?.interface_labels || {}}
                    onVpnSaved={() => { fetchConfig().then(cfg => { setConfig(cfg); onVpnSavedApp?.(cfg) }).catch(() => {}) }}
                    unlabeledVpn={unlabeledVpn}
                  />
                )}
                {activeSection === 'integrations' && (
                  <SettingsIntegrations />
                )}
                {activeSection === 'firewall' && (
                  <SettingsFirewall
                    unifiEnabled={unifiEnabled}
                    supportsFirewall={unifiSettings?.supports_firewall !== false}
                    onRestartWizard={handleRestartWizard}
                  />
                )}
                {activeSection === 'data-backups' && (
                  <SettingsDataBackups totalLogs={totalLogs} storage={storage} onSaved={onUiSettingsChanged} />
                )}
                {activeSection === 'user-interface' && (
                  <SettingsUserInterface onSaved={onUiSettingsChanged} />
                )}
                {activeSection === 'security' && (
                  <SettingsSecurity onAuthEnabled={onAuthEnabled} />
                )}
                {activeSection === 'api' && (
                  <SettingsAPI />
                )}
                {activeSection === 'mcp' && (
                  <SettingsMCP />
                )}
              </>
            )}
            </ViewBoundary>
          </div>
        </div>
      </main>
      {showNotes && latestRelease && (
        <ReleaseNotesModal latestRelease={latestRelease} onClose={() => setShowNotes(false)} currentVersion={version} />
      )}
    </div>
  )
}
