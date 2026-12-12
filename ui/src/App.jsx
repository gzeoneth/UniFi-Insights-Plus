import { isPageVisible, setEmbedVisible } from './lib/pageVisibility'
import { ExclusionProfileProvider, ProfileGate, ProfileNotice } from './components/ExclusionProfiles'
import React, { Suspense, useState, useEffect, useLayoutEffect, useMemo, useCallback, useRef } from 'react'
import LogStream from './components/LogStream'
import ConsoleHeader, { Brand, TABS } from './components/ConsoleHeader'
import ViewBoundary from './components/ViewBoundary'
import { DashboardSkeleton, ThreatMapSkeleton } from './components/PanelSkeletons'
import FlowViewSkeleton from './components/FlowViewSkeleton'
import Login from './components/Login'
import { fetchHealth, fetchConfig, fetchLatestRelease, dismissUpgradeModal, dismissVpnToast, fetchInterfaces, updateUiSettings, fetchUniFiSettings, fetchAuthStatus, fetchAuthMe, authLogout, setAuthExpiredHandler } from './api'
import { loadInterfaceLabels } from './utils'
import { isVpnInterface } from './vpnUtils'
import useSerializedPoll from './hooks/useSerializedPoll'
import { readPreference, writePreference, writeTextPreference } from './lib/preferences'

const SetupWizard = React.lazy(() => import('./components/SetupWizard'))
const SettingsOverlay = React.lazy(() => import('./components/SettingsOverlay'))
const Dashboard = React.lazy(() => import('./components/Dashboard'))
const Operations = React.lazy(() => import('./components/Operations'))
const ThreatMap = React.lazy(() => import('./components/ThreatMap'))
const FlowView = React.lazy(() => import('./components/FlowView'))

const fetchStatusHealth = (_params, options) => fetchHealth(options)

function LoadingSplash() {
  return <div role="status" className="flex items-center justify-center h-dvh">
    <Brand /><span className="sr-only">Loading Insights Plus…</span>
  </div>
}

/** Validate an IP-like string (IPv4 dotted-decimal or IPv6 hex+colon). */
function isValidIpFormat(ip) {
  if (!ip || ip.length > 45) return false
  // IPv4: 1-3 digits separated by dots
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return true
  // IPv6: hex groups with colons (including :: compressed and mixed v4-mapped)
  if (/^[0-9a-fA-F:]+$/.test(ip) && ip.includes(':')) return true
  return false
}
const VALID_RANGES = new Set(['1h','6h','24h','7d','30d','60d','90d','180d','365d'])

function parseDrill(hash) {
  const params = new URLSearchParams(hash.split('?')[1] || '')
  const ip = params.get('ip')
  if (!isValidIpFormat(ip)) return null
  const drill = { [params.get('dir') === 'dst' ? 'dst_ip' : 'src_ip']: ip }
  const range = params.get('range')
  if (VALID_RANGES.has(range)) drill.time_range = range
  return drill
}

const isEmbedded = window.parent !== window

export default function App() {
  const [activeTab, setActiveTab] = useState(() => {
    if (parseDrill(window.location.hash)) return 'logs'
    const hash = window.location.hash.replace('#', '').split('?')[0]
    const valid = TABS.map(t => t.id)
    return valid.includes(hash) ? hash : readPreference('unifi-log-insight:active-tab', 'logs', value => valid.includes(value))
  })
  useEffect(() => { writePreference('unifi-log-insight:active-tab', activeTab) }, [activeTab])
  const healthPoll = useSerializedPoll({ params: {}, fetcher: fetchStatusHealth, intervalMs: 15000 })
  const health = healthPoll.data
  const [healthRequest, setHealthRequest] = useState(0)
  const navigate = useCallback((tab, openHealth = false) => {
    if (openHealth) setHealthRequest(count => count + 1)
    setDrillSource(null)
    setActiveTab(tab)
  }, [])
  const [latestRelease, setLatestRelease] = useState(null)
  const [showWizard, setShowWizard] = useState(false)
  const [showSettings, setShowSettings] = useState(false)
  const [settingsInitialSection, setSettingsInitialSection] = useState(null)
  const [settingsReconfig, setSettingsReconfig] = useState(false)
  const [config, setConfig] = useState(null)
  const [configLoaded, setConfigLoaded] = useState(false)
  const [startupError, setStartupError] = useState('')
  const [showMigrationBanner, setShowMigrationBanner] = useState(false)
  const [showUpgradeModal, setShowUpgradeModal] = useState(false)
  const [dismissChecked, setDismissChecked] = useState(false)
  const [showVpnToast, setShowVpnToast] = useState(false)
  const [mapFlyTo, setMapFlyTo] = useState(null)
  const clearMapFlyTo = useCallback(() => setMapFlyTo(null), [])
  const [logsDrill, setLogsDrill] = useState(null)
  const clearLogsDrill = useCallback(() => setLogsDrill(null), [])
  const [drillSource, setDrillSource] = useState(null)
  const activeTabRef = useRef(activeTab)
  activeTabRef.current = activeTab
  const drillSourceRef = useRef(drillSource)
  drillSourceRef.current = drillSource
  const [unlabeledVpn, setUnlabeledVpn] = useState([])
  const [allInterfaces, setAllInterfaces] = useState(null)
  const [showWanToast, setShowWanToast] = useState(false)
  const [showUnifiToast, setShowUnifiToast] = useState(false)
  const [showProxyToast, setShowProxyToast] = useState(false)
  const [theme, setTheme] = useState(() => {
    const urlTheme = new URLSearchParams(window.location.search).get('theme')
    if (urlTheme === 'light' || urlTheme === 'dark') return urlTheme
    return readPreference('ui_theme', 'dark', value => ['light', 'dark'].includes(value))
  })
  const initialThemeRef = useRef(theme)
  const [logsPaused, setLogsPaused] = useState(false)
  const onLogsPauseChange = useCallback((paused) => setLogsPaused(paused), [])
  const [uiSettings, setUiSettings] = useState(null)
  const [authState, setAuthState] = useState('loading') // 'loading', 'login', 'authenticated', 'none'
  const [signOutState, setSignOutState] = useState(null)
  const [authStatus, setAuthStatus] = useState(null) // response from /api/auth/status

  // Persist URL-derived theme to localStorage so Settings reads the correct value
  useEffect(() => {
    const urlTheme = new URLSearchParams(window.location.search).get('theme')
    if (urlTheme === 'light' || urlTheme === 'dark') {
      writeTextPreference('ui_theme', urlTheme)
    }
  }, [])

  useLayoutEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
  }, [theme])

  // Listen for messages from parent window (when embedded in UniFi iframe)
  useEffect(() => {
    if (window.parent === window) return () => {}

    // Build optional origin allowlist from document.referrer.
    // Referrer may be empty (HTTPS→HTTP downgrade strips it), so this is
    // defense-in-depth — the primary security gate is e.source === window.parent
    // (browser-guaranteed, not spoofable). Message types are harmless UI actions
    // (theme toggle, navigation to validated IPs) so no data exfiltration risk.
    const allowedOrigins = new Set()
    if (document.referrer) {
      try {
        allowedOrigins.add(new URL(document.referrer).origin)
      } catch { /* ignore malformed */ }
    }

    const handler = (e) => {
      if (e.source !== window.parent) return
      if (allowedOrigins.size > 0 && !allowedOrigins.has(e.origin)) return
      if (!e.data || !e.data.type) return
      if (e.data.type === 'uli-visibility') setEmbedVisible(e.data.visible)
      if (e.data.type === 'uli-theme' && (e.data.theme === 'dark' || e.data.theme === 'light')) {
        setTheme(e.data.theme)
      }
      if (e.data.type === 'uli-navigate' && typeof e.data.hash === 'string') {
        const drill = parseDrill(e.data.hash)
        if (drill) {
          setDrillSource(null)
          setLogsDrill(drill)
          setActiveTab('logs')
        }
      }
    }
    window.addEventListener('message', handler)
    return () => window.removeEventListener('message', handler)
  }, [])

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark'
    setTheme(next)
    writeTextPreference('ui_theme', next)
    updateUiSettings({ ui_theme: next }).catch(() => {})
  }

  const reloadConfig = (prefetched) => {
    if (prefetched) {
      setConfig(prefetched)
      setUiSettings(prefetched)
      loadInterfaceLabels(prefetched)
      return Promise.resolve(prefetched)
    }
    return fetchConfig().then(cfg => {
      setConfig(cfg)
      setUiSettings(cfg)
      loadInterfaceLabels(cfg)
      return cfg
    })
  }

  // Auth bootstrap — ref so onAuthEnabled() can also arm the 401 handler
  const bootstrapDoneRef = useRef(false)

  useEffect(() => {
    let mounted = true
    bootstrapDoneRef.current = false

    // Only activate the expired handler after bootstrap confirms auth is active.
    // Otherwise, early 401s from parallel API calls (fetchConfig, fetchHealth, etc.)
    // would prematurely flip to the login screen before authStatus is set.
    setAuthExpiredHandler(() => {
      if (mounted && bootstrapDoneRef.current) {
        setStartupError('')
        setConfigLoaded(false)
        setAuthState('login')
      }
    })

    fetchAuthStatus()
      .then(async (status) => {
        if (!mounted) return
        setAuthStatus(status)

        // Setup wizard takes priority
        if (status.setup_complete === false) {
          setAuthState('none')
          return
        }

        if (!status.auth_enabled_effective) {
          setAuthState('none')
          return
        }

        // Auth enabled, has users — check session
        try {
          const me = await fetchAuthMe()
          if (me.authenticated) {
            bootstrapDoneRef.current = true
            setAuthState('authenticated')
            // Direct HTTPS does not need the reverse proxy trust header.
            if (!status.is_https && !status.proxy_trusted && !sessionStorage.getItem('proxy_toast_dismissed')) {
              setShowProxyToast(true)
            }
          } else {
            bootstrapDoneRef.current = true
            setAuthState('login')
          }
        } catch {
          bootstrapDoneRef.current = true
          setAuthState('login')
        }
      })
      .catch(() => {
        if (mounted) setStartupError('The server did not respond to the sign-in check.')
      })

    return () => {
      mounted = false
      setAuthExpiredHandler(null)
    }
  }, [])

  // Load config + interface labels after auth resolves
  useEffect(() => {
    if (authState === 'loading' || authState === 'login') return
    let mounted = true
    fetchConfig()
      .then(cfg => {
        if (!mounted) return
        setConfig(cfg)
        // Config already includes the display and processing settings.
        setUiSettings(cfg)
        if (!readPreference('ui_theme', null, value => ['light', 'dark'].includes(value)) &&
            ['light', 'dark'].includes(cfg.ui_theme) && cfg.ui_theme !== initialThemeRef.current) {
          setTheme(cfg.ui_theme)
          writeTextPreference('ui_theme', cfg.ui_theme)
        }
        loadInterfaceLabels(cfg)
        if (cfg.setup_complete === false) {
          setShowWizard(true)
        }
        // Check for auto-migrated users (empty labels = defaults)
        if (cfg.setup_complete !== false &&
            Object.keys(cfg.interface_labels || {}).length === 0 &&
            !localStorage.getItem('migration_banner_dismissed')) {
          setShowMigrationBanner(true)
        }
        // Log-detection deprecation modal (Phase 1 transition)
        // Shows once per session for log-detection users, permanently
        // dismissible via checkbox.  Removal target: phase 2.
        if (cfg.setup_complete === true &&
            cfg.wizard_path === 'log_detection' &&
            !cfg.upgrade_v2_dismissed) {
          setShowUpgradeModal(true)
        }
        setConfigLoaded(true)
      })
      .catch(err => {
        if (mounted && (!bootstrapDoneRef.current || err.message !== 'Session expired')) setStartupError('Network configuration could not be loaded.')
      })
    return () => { mounted = false }
  }, [authState]) // eslint-disable-line react-hooks/exhaustive-deps

  // Auto-dismiss once HTTPS is verified or the proxy trust header is configured.
  useEffect(() => {
    if (!showProxyToast) return
    const interval = setInterval(() => {
      if (!isPageVisible()) return
      fetchAuthStatus().then(status => {
        if (status.is_https || status.proxy_trusted) {
          setShowProxyToast(false)
          setAuthStatus(prev => ({ ...prev, proxy_trusted: status.proxy_trusted, is_https: status.is_https }))
        }
      }).catch(() => {})
    }, 10000)
    return () => clearInterval(interval)
  }, [showProxyToast])

  // Detect unlabeled VPN interfaces and show toast (polls every 5 min)
  useEffect(() => {
    if (authState === 'loading' || authState === 'login') return
    if (!config || !configLoaded) return

    let disposed = false
    const checkVpn = () => {
      if (!isPageVisible()) return
      const vpnNets = config.vpn_networks || {}
      const wanSet = new Set(config.wan_interfaces || [])
      fetchInterfaces().then(data => {
        if (disposed) return
        const ifaces = data.interfaces || []
        setAllInterfaces(ifaces)
        const unlabeled = ifaces.filter(i => {
          if (wanSet.has(i.name) || i.name.startsWith('br') || i.name.startsWith('eth')) return false
          if (vpnNets[i.name]) return false
          return isVpnInterface(i.name)
        })
        setUnlabeledVpn(unlabeled)
        if (!unlabeled.length) { setShowVpnToast(false); return }
        // vpn_toast_dismissed is now a list of interface names (was boolean).
        // API returns [] when the old boolean True is still stored.
        const dismissedVpn = new Set(Array.isArray(config.vpn_toast_dismissed) ? config.vpn_toast_dismissed : [])
        const freshUnlabeled = unlabeled.filter(i => !dismissedVpn.has(i.name))
        if (!freshUnlabeled.length) { setShowVpnToast(false); return }
        setShowVpnToast(true)
      }).catch(() => {})
    }

    checkVpn()
    const interval = setInterval(checkVpn, 300000)
    return () => { disposed = true; clearInterval(interval) }
  }, [authState, config, configLoaded]) // eslint-disable-line react-hooks/exhaustive-deps

  // Check UniFi controller connection status and show toast if disconnected
  useEffect(() => {
    if (authState === 'loading' || authState === 'login') return
    if (!config || !configLoaded) return
    if (!config.unifi_enabled) return
    const dismissed = sessionStorage.getItem('unifi_toast_dismissed')
    if (dismissed) return
    fetchUniFiSettings().then(data => {
      if (data.host && data.api_key_set && data.status?.connected === false) {
        setShowUnifiToast(true)
      }
    }).catch(() => {})
  }, [authState, config, configLoaded]) // eslint-disable-line react-hooks/exhaustive-deps

  // Prompt multi-WAN users to reconfigure when WAN IP mapping is missing
  useEffect(() => {
    if (!config || !configLoaded) return
    if ((config.wan_interfaces || []).length < 2) return
    const ipMap = config.wan_ip_by_iface || {}
    if (Object.keys(ipMap).length > 0) return // Already has WAN IP mapping
    const dismissed = localStorage.getItem('wan_toast_dismissed')
    if (dismissed && Date.now() - parseInt(dismissed) < 7 * 24 * 3600 * 1000) return
    setShowWanToast(true)
  }, [config, configLoaded])

  useEffect(() => {
    if (!health?.version) return
    const cached = sessionStorage.getItem('latest_release')
    if (cached) {
      try {
        const { data, ts } = JSON.parse(cached)
        if (Date.now() - ts < 3600000) { setLatestRelease(data); return }
      } catch { /* ignore */ }
    }
    fetchLatestRelease(health.version).then(release => {
      if (release) {
        setLatestRelease(release)
        sessionStorage.setItem('latest_release', JSON.stringify({ data: release, ts: Date.now() }))
      }
    }).catch(() => { /* An offline console can still display the installed version. */ })
  }, [health?.version])

  // Listen for "View on map" events from LogDetail
  useEffect(() => {
    const handler = (e) => {
      setMapFlyTo(e.detail)
      setActiveTab('threat-map')
    }
    window.addEventListener('viewOnMap', handler)
    return () => window.removeEventListener('viewOnMap', handler)
  }, [])

  // Listen for "Drill to logs" events from FlowView
  useEffect(() => {
    const handler = (e) => {
      setDrillSource(activeTabRef.current)
      // Ranked addresses include all event types with this action.
      // The Flow graph and its IP pairs are specifically firewall events.
      setLogsDrill(activeTabRef.current === 'dashboard' ? { ...e.detail, log_type: null } : e.detail)
      setActiveTab('logs')
    }
    window.addEventListener('drillToLogs', handler)
    return () => window.removeEventListener('drillToLogs', handler)
  }, [])

  // Keep links, back/forward and extension deep links consistent. The
  // initial visit still restores the last tab when there is no explicit hash.
  useEffect(() => {
    const followHash = () => {
      const hash = window.location.hash
      const drill = parseDrill(hash)
      const tab = hash.slice(1).split('?')[0]
      if (drill) {
        setLogsDrill(drill)
        navigate('logs')
        history.replaceState(null, '', '#logs')
      } else if (TABS.some(t => t.id === tab)) navigate(tab)
    }
    if (window.location.hash.includes('?')) followHash()
    window.addEventListener('hashchange', followHash)
    return () => window.removeEventListener('hashchange', followHash)
  }, [navigate])

  // Listen for "Return from drill" — navigate back to source tab
  useEffect(() => {
    const handler = () => {
      if (drillSourceRef.current) {
        setActiveTab(drillSourceRef.current)
        setDrillSource(null)
      }
    }
    window.addEventListener('returnFromDrill', handler)
    return () => window.removeEventListener('returnFromDrill', handler)
  }, [])

  const initialRoute = useRef(true)
  useEffect(() => {
    document.title = `${TABS.find(tab => tab.id === activeTab).label} · Insights Plus`
    if (!isEmbedded && window.location.hash !== '#' + activeTab) {
      const method = initialRoute.current ? 'replaceState' : 'pushState'
      history[method](null, '', '#' + activeTab)
    }
    initialRoute.current = false
  }, [activeTab])

  const maxFilterDays = useMemo(() => {
    if (!health) return null
    const retention = health.retention_days || 60
    if (health.oldest_log_at) {
      const ts = new Date(health.oldest_log_at).getTime()
      if (!isFinite(ts)) return null
      const dataAge = Math.max(0, Math.ceil((Date.now() - ts) / 86400e3))
      return Math.min(dataAge, retention)
    }
    return 0 // no logs yet — sub-day ranges only
  }, [health])

  const signOut = async () => {
    setSignOutState('pending')
    setConfigLoaded(false)
    try {
      await authLogout()
      setAuthState('login')
      setSignOutState(null)
    } catch {
      setSignOutState('failed')
    }
  }
  if (signOutState) return <main className="min-h-dvh flex items-center justify-center p-4">
    <div className="login-panel space-y-5">
      <Brand />
      {signOutState === 'pending' ? <p role="status">Signing out…</p> : <>
        <p role="alert">Couldn’t confirm sign-out. Your session may still be active.</p>
        <button className="console-button primary" onClick={signOut}>Retry sign-out</button>
      </>}
    </div>
  </main>

  if (startupError) return <main className="min-h-dvh flex items-center justify-center p-4">
    <div role="alert" className="login-panel space-y-5">
      <Brand />
      <p>{startupError}</p>
      <button className="console-button primary" onClick={() => window.location.reload()}>Retry connection</button>
    </div>
  </main>

  // Auth gates
  if (authState === 'loading') {
    return <LoadingSplash />
  }

  if (authState === 'login') {
    return (
      <Login
        isHttps={authStatus?.is_https}
        proxyTrusted={authStatus?.proxy_trusted}
        isEmbedded={isEmbedded}
        version={health?.version}
        onSuccess={() => setAuthState('authenticated')}
      />
    )
  }

  if (!configLoaded) {
    return <LoadingSplash />
  }

  // Show setup wizard if not configured
  if (showWizard) {
    return <ViewBoundary><SetupWizard onComplete={() => {
      reloadConfig().catch(() => {})
      setShowWizard(false)
    }} /></ViewBoundary>
  }

  // Show settings overlay (also hosts reconfigure wizard)
  if (showSettings) {
    return <ViewBoundary><SettingsOverlay
      onClose={() => {
        reloadConfig().catch(() => {})
        setTheme(readPreference('ui_theme', 'dark', value => ['light', 'dark'].includes(value)))
        setShowSettings(false)
        setSettingsReconfig(false)
        setSettingsInitialSection(null)
      }}
      startInReconfig={settingsReconfig}
      initialSection={settingsInitialSection}
      unlabeledVpn={unlabeledVpn}
      onVpnSaved={(cfg) => reloadConfig(cfg).catch(() => {})}
      version={health?.version}
      latestRelease={latestRelease}
      totalLogs={health?.total_logs}
      storage={health?.storage}
      onAuthEnabled={() => { bootstrapDoneRef.current = true; setAuthState('authenticated') }}
      onUiSettingsChanged={setUiSettings}
    /></ViewBoundary>
  }

  return (
    <ExclusionProfileProvider>
    <div className={`h-dvh flex flex-col console-root${logsPaused && activeTab === 'logs' ? ' logs-paused' : ''}`}>
      {/* Log-detection deprecation modal — Phase 1 transition, removal target: phase 2 */}
      {showUpgradeModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60">
          <div className="bg-gray-950 border border-gray-700 rounded-xl p-6 max-w-md mx-4 shadow-2xl">
            <div className="flex items-start gap-2 bg-yellow-500/10 border border-yellow-500/30 rounded px-3 py-2 mb-4">
              <svg className="w-4 h-4 text-yellow-400 shrink-0 mt-0.5" fill="none" viewBox="0 0 24 24" strokeWidth="1.5" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126ZM12 15.75h.007v.008H12v-.008Z" />
              </svg>
              <p className="text-sm text-yellow-400/90">Log-based setup is deprecated</p>
            </div>
            <p className="text-sm text-gray-300 mb-3">
              Your installation was configured using log-based network detection, which will be
              removed in the next major release.
            </p>
            <p className="text-sm text-gray-400 mb-5">
              To continue using Insights Plus, connect your UniFi controller
              via <span className="text-gray-300">Settings &rarr; UniFi Connection</span>.
            </p>
            <div className="flex items-center justify-between">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  id="log-deprecation-dismiss"
                  className="rounded border-gray-600 bg-gray-800 text-teal-600 focus:ring-teal-500/30"
                  onChange={(e) => setDismissChecked(e.target.checked)}
                />
                <span className="text-sm text-gray-500">Don't warn me again</span>
              </label>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => { if (dismissChecked) dismissUpgradeModal().catch(() => {}); setShowUpgradeModal(false); setDismissChecked(false); setSettingsReconfig(true); setShowSettings(true) }}
                  className="px-4 py-2 rounded-lg text-sm font-medium bg-teal-600 hover:bg-teal-500 text-white transition-colors"
                >
                  Configure UniFi
                </button>
                <button
                  onClick={() => { if (dismissChecked) dismissUpgradeModal().catch(() => {}); setShowUpgradeModal(false); setDismissChecked(false) }}
                  className="px-4 py-2 rounded-lg text-sm font-medium bg-gray-800 hover:bg-gray-700 text-gray-300 transition-colors"
                >
                  OK
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Migration banner */}
      {showMigrationBanner && (
        <div className="flex items-center justify-between px-4 py-2 bg-blue-500/10 border-b border-blue-500/30 text-xs text-blue-400">
          <span>
            Your network configuration was auto-detected with default settings. Click the
            <button
              onClick={() => { setShowMigrationBanner(false); setShowSettings(true) }}
              className="underline mx-1 hover:text-blue-300"
            >
              Settings
            </button>
            gear to review and customize interface labels.
          </span>
          <button
            onClick={() => {
              setShowMigrationBanner(false)
              localStorage.setItem('migration_banner_dismissed', '1')
            }}
            className="text-blue-400 hover:text-blue-300 ml-4"
          >
            &#x2715;
          </button>
        </div>
      )}

      {/* Reverse proxy not configured toast */}
      {showProxyToast && (
        <div className="flex items-center justify-between px-4 py-2 bg-amber-500/10 border-b border-amber-500/30 text-xs text-amber-400">
          <span>
            Reverse proxy trust is not configured &mdash; HTTPS detection and IP forwarding may not work.{' '}
            <button
              onClick={() => { setShowProxyToast(false); setSettingsInitialSection('security'); setShowSettings(true) }}
              className="underline hover:text-amber-300"
            >
              Configure in Settings &rarr; Security
            </button>
          </span>
          <button
            onClick={() => {
              setShowProxyToast(false)
              sessionStorage.setItem('proxy_toast_dismissed', '1')
            }}
            className="text-amber-400 hover:text-amber-300 ml-4"
          >
            &#x2715;
          </button>
        </div>
      )}

      {/* UniFi controller disconnected toast */}
      {showUnifiToast && (
        <div className="flex items-center justify-between px-4 py-2 bg-red-500/10 border-b border-red-500/30 text-xs text-red-400">
          <span>
            UniFi controller is not connected.{' '}
            <button
              onClick={() => { setShowUnifiToast(false); setShowSettings(true) }}
              className="underline hover:text-red-300"
            >
              Go to Settings to reconnect
            </button>
          </span>
          <button
            onClick={() => {
              setShowUnifiToast(false)
              sessionStorage.setItem('unifi_toast_dismissed', '1')
            }}
            className="text-red-400 hover:text-red-300 ml-4"
          >
            &#x2715;
          </button>
        </div>
      )}

      {/* WAN detection toast */}
      {showWanToast && (
        <div className="flex items-center justify-between px-4 py-2 bg-blue-500/10 border-b border-blue-500/30 text-xs text-blue-400">
          <span>
            Multiple WAN interfaces detected without IP mapping.{' '}
            <button
              onClick={() => { setShowWanToast(false); setSettingsReconfig(true); setShowSettings(true) }}
              className="underline hover:text-blue-300"
            >
              Reconfigure to resolve WAN IPs
            </button>
          </span>
          <button
            onClick={() => {
              setShowWanToast(false)
              localStorage.setItem('wan_toast_dismissed', String(Date.now()))
            }}
            className="text-blue-400 hover:text-blue-300 ml-4"
          >
            &#x2715;
          </button>
        </div>
      )}

      {/* VPN toast */}
      {showVpnToast && (
        <div className="flex items-center justify-between px-4 py-2 bg-teal-500/10 border-b border-teal-500/30 text-xs text-teal-400">
          <span>
            Unlabeled VPN networks found.{' '}
            <button
              onClick={() => { setShowVpnToast(false); setShowSettings(true) }}
              className="underline hover:text-teal-300"
            >
              Configure them here
            </button>
            {' | '}
            <button
              onClick={() => { setShowVpnToast(false); dismissVpnToast(unlabeledVpn.map(i => i.name)).then(() => reloadConfig()).catch(() => {}) }}
              className="underline hover:text-teal-300"
            >
              Dismiss
            </button>
          </span>
          <button
            data-testid="vpn-toast-close"
            onClick={() => setShowVpnToast(false)}
            className="text-teal-400 hover:text-teal-300 ml-4"
          >
            &#x2715;
          </button>
        </div>
      )}

      <ConsoleHeader activeTab={activeTab} navigate={navigate} health={health} failed={Boolean(healthPoll.error)}
        theme={theme} toggleTheme={toggleTheme} embedded={isEmbedded} settings={() => setShowSettings(true)}
        logout={authState === 'authenticated' ? signOut : null} />
      <ProfileNotice activeTab={activeTab} />
      <main className="flex-1 min-h-0 overflow-hidden">
        <ProfileGate activeTab={activeTab}>
        <ViewBoundary key={drillSource === 'flow-view' ? 'flow-view' : activeTab}>
        {activeTab === 'logs' && <LogStream version={health?.version} latestRelease={latestRelease} maxFilterDays={maxFilterDays} drillFilters={logsDrill} onDrillConsumed={clearLogsDrill} interfaces={allInterfaces} onPauseChange={onLogsPauseChange} uiSettings={uiSettings} />}
        <Suspense fallback={<DashboardSkeleton />}>
          {activeTab === 'dashboard' && <Dashboard maxFilterDays={maxFilterDays} />}
          {activeTab === 'operations' && <Operations healthRequest={healthRequest} databasePoll={healthPoll} />}
        </Suspense>
        <Suspense fallback={<FlowViewSkeleton />}>
          {(activeTab === 'flow-view' || drillSource === 'flow-view') && (
            <div className={activeTab !== 'flow-view' ? 'hidden' : 'contents'}>
              <FlowView maxFilterDays={maxFilterDays} />
            </div>
          )}
        </Suspense>
        <Suspense fallback={<ThreatMapSkeleton />}>
          {activeTab === 'threat-map' && <ThreatMap maxFilterDays={maxFilterDays} flyTo={mapFlyTo} onFlyToDone={clearMapFlyTo} />}
        </Suspense>
        </ViewBoundary>
        </ProfileGate>
      </main>
    </div>
    </ExclusionProfileProvider>
  )
}
