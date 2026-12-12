import { useCallback, useEffect, useRef, useState } from 'react'
import { fetchAuthStatus, fetchAuthMe, authChangePassword, authSetup, updateSessionTtl, fetchProxyToken } from '../api'
import CopyButton from './CopyButton'
import BrowserPrivacy from './BrowserPrivacy'

const INPUT_CLS = 'w-full px-3 py-1.5 bg-black border border-gray-700 rounded text-sm text-gray-200 placeholder-gray-500 focus:outline-none focus:border-teal-500 focus:ring-2 focus:ring-teal-500/20'

export default function SettingsSecurity({ onAuthEnabled }) {
  const [authStatus, setAuthStatus] = useState(null)
  const [me, setMe] = useState(null)
  const [loading, setLoading] = useState(true)

  // Change password
  const [showPwChange, setShowPwChange] = useState(false)
  const [currentPw, setCurrentPw] = useState('')
  const [newPw, setNewPw] = useState('')
  const [confirmPw, setConfirmPw] = useState('')
  const [pwSaving, setPwSaving] = useState(false)
  const [pwStatus, setPwStatus] = useState(null) // { type: 'saved'|'error', text }
  const [showCurrentPw, setShowCurrentPw] = useState(false)
  const [showNewPw, setShowNewPw] = useState(false)
  const [showConfirmPw, setShowConfirmPw] = useState(false)

  // Enable auth (first-user setup)
  const [setupUser, setSetupUser] = useState('admin')
  const [setupPw, setSetupPw] = useState('')
  const [setupConfirm, setSetupConfirm] = useState('')
  const [setupSaving, setSetupSaving] = useState(false)
  const [setupStatus, setSetupStatus] = useState(null) // { type: 'saved'|'error', text }
  const [showSetupPw, setShowSetupPw] = useState(false)
  const [showSetupConfirm, setShowSetupConfirm] = useState(false)

  // Session duration
  const [sessionTtl, setSessionTtl] = useState(168)
  const [ttlSaving, setTtlSaving] = useState(false)
  const [ttlStatus, setTtlStatus] = useState(null) // 'saved' | 'error'

  const requestId = useRef(0)
  const reload = useCallback(async function reload() {
    const request = ++requestId.current
    setLoading(true)
    try {
      const [status, meResp] = await Promise.allSettled([
        fetchAuthStatus(),
        fetchAuthMe(),
      ])
      if (request !== requestId.current) return
      setMe(meResp.status === 'fulfilled' ? meResp.value : null)
      if (status.status === 'fulfilled' && typeof status.value?.auth_enabled_effective === 'boolean') {
        const { auth_enabled_effective, has_admin, is_https, proxy_trusted, session_ttl_hours } = status.value
        setAuthStatus({ auth_enabled_effective, has_admin, is_https, proxy_trusted, session_ttl_hours })
        if (session_ttl_hours) setSessionTtl(session_ttl_hours)
      } else {
        setAuthStatus(null)
      }
    } finally {
      if (request === requestId.current) setLoading(false)
    }
  }, [])

  useEffect(() => {
    reload()
    return () => { requestId.current++ }
  }, [reload])

  async function handleChangePassword(e) {
    e.preventDefault()
    setPwStatus(null)
    if (newPw !== confirmPw) { setPwStatus({ type: 'error', text: 'Passwords do not match' }); return }
    if (newPw.length < 8) { setPwStatus({ type: 'error', text: 'Password must be at least 8 characters' }); return }
    setPwSaving(true)
    try {
      await authChangePassword(currentPw, newPw)
      setPwStatus({ type: 'saved', text: 'Password changed' })
      setShowPwChange(false)
      setCurrentPw('')
      setNewPw('')
      setConfirmPw('')
    } catch (err) {
      setPwStatus({ type: 'error', text: err.message || 'Failed to change password' })
    } finally {
      setPwSaving(false)
    }
  }

  async function handleEnableAuth(e) {
    e.preventDefault()
    setSetupStatus(null)
    if (setupPw !== setupConfirm) { setSetupStatus({ type: 'error', text: 'Passwords do not match' }); return }
    if (setupPw.length < 8) { setSetupStatus({ type: 'error', text: 'Password must be at least 8 characters' }); return }
    if (!setupUser.trim()) { setSetupStatus({ type: 'error', text: 'Username is required' }); return }
    setSetupSaving(true)
    try {
      await authSetup(setupUser.trim(), setupPw)
      setSetupUser('')
      setSetupPw('')
      setSetupConfirm('')
      onAuthEnabled?.()
      reload()
    } catch (err) {
      setSetupStatus({ type: 'error', text: err.message || 'Setup failed' })
    } finally {
      setSetupSaving(false)
    }
  }

  async function handleSaveSessionTtl() {
    setTtlSaving(true)
    setTtlStatus(null)
    try {
      await updateSessionTtl(sessionTtl)
      setAuthStatus(prev => ({ ...prev, session_ttl_hours: sessionTtl }))
      setTtlStatus('saved')
    } catch {
      setTtlStatus('error')
    } finally {
      setTtlSaving(false)
    }
  }

  function handleCancelPwChange() {
    setShowPwChange(false)
    setCurrentPw('')
    setNewPw('')
    setConfirmPw('')
    setPwStatus(null)
  }

  if (loading) return (
    <div className="space-y-8">
      <section>
        <h2 className="text-base font-semibold text-gray-300 mb-3 uppercase tracking-wider">Authentication</h2>
        <div className="rounded-lg border border-gray-700 bg-gray-950 px-4 py-3 animate-pulse">
          <div className="flex items-center justify-between">
            <div className="h-4 w-32 bg-gray-800 rounded" />
            <div className="h-4 w-16 bg-gray-800 rounded" />
          </div>
        </div>
      </section>
    </div>
  )

  if (!authStatus) return (
    <div className="space-y-8">
      <div role="alert" className="flex items-center gap-3 text-sm">
        Could not verify authentication status.
        <button type="button" className="console-button" onClick={reload}>Retry</button>
      </div>
      <BrowserPrivacy />
    </div>
  )
  const authEnabled = authStatus.auth_enabled_effective
  const admin = authEnabled && me?.authenticated === true && me.role === 'admin'

  return (
    <div className="space-y-8">
      <section>
        <h2 className="text-base font-semibold text-gray-300 mb-3 uppercase tracking-wider">Authentication</h2>
        <div className="rounded-lg border border-gray-700 bg-gray-950">
          {/* Status */}
          <div className="px-4 py-3">
            <div className="flex items-center justify-between">
              <span className="text-sm text-gray-200 font-medium">
                {authEnabled ? 'Authentication' : 'Authentication disabled'}
              </span>
              <span className={`flex items-center gap-1.5 text-sm leading-none ${authEnabled ? 'text-emerald-400' : 'text-gray-500'}`}>
                <span className={`w-1.5 h-1.5 rounded-full block ${authEnabled ? 'bg-emerald-400' : 'bg-gray-500'}`} />
                {authEnabled ? 'Active' : 'Inactive'}
              </span>
            </div>
            {!authEnabled && (
              <p className="mt-2 text-sm text-gray-500">
                Set <code className="px-1 py-0.5 bg-gray-800 rounded text-gray-400 text-sm">AUTH_ENABLED=true</code> in your <code className="px-1 py-0.5 bg-gray-800 rounded text-gray-400 text-sm">.env</code> or <code className="px-1 py-0.5 bg-gray-800 rounded text-gray-400 text-sm">docker-compose.yml</code> and restart the container.
              </p>
            )}
          </div>

          {!authEnabled && !authStatus?.has_admin && (
            <>
              <div className="border-t border-gray-800" />
              <div className="p-5">
                {authStatus?.is_https ? (
                  <>
                  <form onSubmit={handleEnableAuth} className="space-y-3 max-w-sm">
                    <p className="text-sm text-gray-500 mb-3">Create an admin account to enable authentication and protect your instance.</p>
                    <input
                      type="text"
                      placeholder="Username"
                      value={setupUser}
                      onChange={e => setSetupUser(e.target.value)}
                      disabled={setupSaving}
                      autoComplete="username"
                      className={`${INPUT_CLS} disabled:opacity-50`}
                    />
                    <div className="relative">
                      <input
                        type={showSetupPw ? 'text' : 'password'}
                        placeholder="Password (min 8 characters)"
                        value={setupPw}
                        onChange={e => setSetupPw(e.target.value)}
                        disabled={setupSaving}
                        autoComplete="new-password"
                        className={`${INPUT_CLS} disabled:opacity-50 pr-10`}
                      />
                      <button type="button" onClick={() => setShowSetupPw(v => !v)} aria-label={showSetupPw ? 'Hide password' : 'Show password'} className="absolute inset-y-0 right-0 flex items-center pr-3 text-gray-500 hover:text-gray-300 transition-colors">
                        {showSetupPw ? (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M3.98 8.223A10.477 10.477 0 0 0 1.934 12c1.292 4.338 5.31 7.5 10.066 7.5.993 0 1.953-.138 2.863-.395M6.228 6.228A10.451 10.451 0 0 1 12 4.5c4.756 0 8.773 3.162 10.065 7.498a10.522 10.522 0 0 1-4.293 5.774M6.228 6.228 3 3m3.228 3.228 3.65 3.65m7.894 7.894L21 21m-3.228-3.228-3.65-3.65m0 0a3 3 0 1 0-4.243-4.243m4.242 4.242L9.88 9.88" /></svg>
                        ) : (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M2.036 12.322a1.012 1.012 0 0 1 0-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178Z" /><path strokeLinecap="round" strokeLinejoin="round" d="M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z" /></svg>
                        )}
                      </button>
                    </div>
                    <div className="relative">
                      <input
                        type={showSetupConfirm ? 'text' : 'password'}
                        placeholder="Confirm password"
                        value={setupConfirm}
                        onChange={e => setSetupConfirm(e.target.value)}
                        disabled={setupSaving}
                        autoComplete="new-password"
                        className={`${INPUT_CLS} disabled:opacity-50 pr-10`}
                      />
                      <button type="button" onClick={() => setShowSetupConfirm(v => !v)} aria-label={showSetupConfirm ? 'Hide password' : 'Show password'} className="absolute inset-y-0 right-0 flex items-center pr-3 text-gray-500 hover:text-gray-300 transition-colors">
                        {showSetupConfirm ? (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M3.98 8.223A10.477 10.477 0 0 0 1.934 12c1.292 4.338 5.31 7.5 10.066 7.5.993 0 1.953-.138 2.863-.395M6.228 6.228A10.451 10.451 0 0 1 12 4.5c4.756 0 8.773 3.162 10.065 7.498a10.522 10.522 0 0 1-4.293 5.774M6.228 6.228 3 3m3.228 3.228 3.65 3.65m7.894 7.894L21 21m-3.228-3.228-3.65-3.65m0 0a3 3 0 1 0-4.243-4.243m4.242 4.242L9.88 9.88" /></svg>
                        ) : (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M2.036 12.322a1.012 1.012 0 0 1 0-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178Z" /><path strokeLinecap="round" strokeLinejoin="round" d="M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z" /></svg>
                        )}
                      </button>
                    </div>
                    <div className="flex items-center gap-3">
                      <button
                        type="submit"
                        disabled={setupSaving || !setupUser.trim() || setupPw.length < 8 || setupPw !== setupConfirm}
                        className="px-4 py-1.5 bg-teal-600 hover:bg-teal-500 text-white text-sm rounded disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
                      >
                        {setupSaving ? 'Creating account...' : 'Enable Authentication'}
                      </button>
                      {setupStatus?.type === 'error' && (
                        <span className="text-sm text-red-400">{setupStatus.text}</span>
                      )}
                    </div>
                  </form>
                  <div className="mt-4 p-3 rounded bg-blue-500/10 border border-blue-500/30 text-sm text-blue-300">
                    <p className="font-medium text-blue-300">Before enabling authentication, please read:</p>
                    <ul className="mt-1.5 list-disc list-inside space-y-1">
                      <li>
                        <a href="https://insightsplus.dev/docs/authentication" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 transition-colors">
                          Authentication guide
                          <svg className="w-3 h-3" fill="none" stroke="currentColor" strokeWidth={2} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" /></svg>
                        </a>
                        {' '}&mdash; HTTPS/proxy requirements, session management, API tokens
                      </li>
                      <li>
                        <a href="https://insightsplus.dev/docs/browser-extension" target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-blue-400 hover:text-blue-300 transition-colors">
                          Browser extension setup
                          <svg className="w-3 h-3" fill="none" stroke="currentColor" strokeWidth={2} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" /></svg>
                        </a>
                        {' '}&mdash; token configuration, HTTPS requirement, extension compatibility
                      </li>
                    </ul>
                  </div>
                  </>
                  ) : (
                    <div className="flex items-start gap-2 bg-yellow-500/10 border border-yellow-500/30 rounded px-3 py-2">
                      <svg className="w-4 h-4 text-yellow-400 shrink-0 mt-0.5" fill="currentColor" viewBox="0 0 20 20">
                        <path fillRule="evenodd" d="M8.485 2.495c.673-1.167 2.357-1.167 3.03 0l6.28 10.875c.673 1.167-.17 2.625-1.516 2.625H3.72c-1.347 0-2.189-1.458-1.515-2.625L8.485 2.495zM10 6a.75.75 0 01.75.75v3.5a.75.75 0 01-1.5 0v-3.5A.75.75 0 0110 6zm0 9a1 1 0 100-2 1 1 0 000 2z" clipRule="evenodd" />
                      </svg>
                      <p className="text-sm text-yellow-400/90">Enabling authentication requires HTTPS. Use the app's HTTPS address or a TLS reverse proxy.</p>
                    </div>
                  )
                }
              </div>
            </>
          )}

          {authEnabled && me && (
            <>
              <div className="border-t border-gray-800" />
              <div className="p-5 space-y-3">
                <div className="flex items-center gap-2 text-sm">
                  <span className="text-gray-500">Signed in as:</span>
                  <span className="text-gray-200 font-medium">{me.username}</span>
                  <span className="px-1.5 py-0.5 text-xs rounded bg-gray-800 text-gray-400">{me.role || 'user'}</span>
                </div>
                <div className="flex items-center gap-3">
                  <button
                    onClick={() => { setShowPwChange(!showPwChange); setPwStatus(null) }}
                    className="px-3 py-1.5 rounded text-sm font-medium border border-gray-600 text-gray-300 hover:bg-gray-700 hover:text-white transition-colors"
                  >
                    Change password
                  </button>
                  {!showPwChange && pwStatus?.type === 'saved' && (
                    <span className="text-sm text-emerald-400">{pwStatus.text}</span>
                  )}
                </div>

                {showPwChange && (
                  <form onSubmit={handleChangePassword} className="mt-3 space-y-3 max-w-sm">
                    <div className="relative">
                      <input
                        type={showCurrentPw ? 'text' : 'password'}
                        placeholder="Current password"
                        value={currentPw}
                        onChange={e => setCurrentPw(e.target.value)}
                        required
                        className={`${INPUT_CLS} pr-10`}
                      />
                      <button type="button" onClick={() => setShowCurrentPw(v => !v)} aria-label={showCurrentPw ? 'Hide password' : 'Show password'} className="absolute inset-y-0 right-0 flex items-center pr-3 text-gray-500 hover:text-gray-300 transition-colors">
                        {showCurrentPw ? (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M3.98 8.223A10.477 10.477 0 0 0 1.934 12c1.292 4.338 5.31 7.5 10.066 7.5.993 0 1.953-.138 2.863-.395M6.228 6.228A10.451 10.451 0 0 1 12 4.5c4.756 0 8.773 3.162 10.065 7.498a10.522 10.522 0 0 1-4.293 5.774M6.228 6.228 3 3m3.228 3.228 3.65 3.65m7.894 7.894L21 21m-3.228-3.228-3.65-3.65m0 0a3 3 0 1 0-4.243-4.243m4.242 4.242L9.88 9.88" /></svg>
                        ) : (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M2.036 12.322a1.012 1.012 0 0 1 0-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178Z" /><path strokeLinecap="round" strokeLinejoin="round" d="M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z" /></svg>
                        )}
                      </button>
                    </div>
                    <div className="relative">
                      <input
                        type={showNewPw ? 'text' : 'password'}
                        placeholder="New password (min 8 characters)"
                        value={newPw}
                        onChange={e => setNewPw(e.target.value)}
                        required
                        minLength={8}
                        className={`${INPUT_CLS} pr-10`}
                      />
                      <button type="button" onClick={() => setShowNewPw(v => !v)} aria-label={showNewPw ? 'Hide password' : 'Show password'} className="absolute inset-y-0 right-0 flex items-center pr-3 text-gray-500 hover:text-gray-300 transition-colors">
                        {showNewPw ? (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M3.98 8.223A10.477 10.477 0 0 0 1.934 12c1.292 4.338 5.31 7.5 10.066 7.5.993 0 1.953-.138 2.863-.395M6.228 6.228A10.451 10.451 0 0 1 12 4.5c4.756 0 8.773 3.162 10.065 7.498a10.522 10.522 0 0 1-4.293 5.774M6.228 6.228 3 3m3.228 3.228 3.65 3.65m7.894 7.894L21 21m-3.228-3.228-3.65-3.65m0 0a3 3 0 1 0-4.243-4.243m4.242 4.242L9.88 9.88" /></svg>
                        ) : (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M2.036 12.322a1.012 1.012 0 0 1 0-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178Z" /><path strokeLinecap="round" strokeLinejoin="round" d="M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z" /></svg>
                        )}
                      </button>
                    </div>
                    <div className="relative">
                      <input
                        type={showConfirmPw ? 'text' : 'password'}
                        placeholder="Confirm new password"
                        value={confirmPw}
                        onChange={e => setConfirmPw(e.target.value)}
                        required
                        className={`${INPUT_CLS} pr-10`}
                      />
                      <button type="button" onClick={() => setShowConfirmPw(v => !v)} aria-label={showConfirmPw ? 'Hide password' : 'Show password'} className="absolute inset-y-0 right-0 flex items-center pr-3 text-gray-500 hover:text-gray-300 transition-colors">
                        {showConfirmPw ? (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M3.98 8.223A10.477 10.477 0 0 0 1.934 12c1.292 4.338 5.31 7.5 10.066 7.5.993 0 1.953-.138 2.863-.395M6.228 6.228A10.451 10.451 0 0 1 12 4.5c4.756 0 8.773 3.162 10.065 7.498a10.522 10.522 0 0 1-4.293 5.774M6.228 6.228 3 3m3.228 3.228 3.65 3.65m7.894 7.894L21 21m-3.228-3.228-3.65-3.65m0 0a3 3 0 1 0-4.243-4.243m4.242 4.242L9.88 9.88" /></svg>
                        ) : (
                          <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" d="M2.036 12.322a1.012 1.012 0 0 1 0-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178Z" /><path strokeLinecap="round" strokeLinejoin="round" d="M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z" /></svg>
                        )}
                      </button>
                    </div>
                    <div className="flex items-center gap-3">
                      <button
                        type="submit"
                        disabled={pwSaving}
                        className="px-3 py-1.5 bg-teal-600 hover:bg-teal-500 text-white text-sm rounded disabled:opacity-50 transition-colors"
                      >
                        {pwSaving ? 'Saving...' : 'Update Password'}
                      </button>
                      <button
                        type="button"
                        onClick={handleCancelPwChange}
                        className="px-3 py-1.5 text-sm text-gray-400 hover:text-gray-200 transition-colors"
                      >
                        Cancel
                      </button>
                      {pwStatus?.type === 'error' && (
                        <span className="text-sm text-red-400">{pwStatus.text}</span>
                      )}
                    </div>
                  </form>
                )}
              </div>
            </>
          )}
        </div>
      </section>

      <BrowserPrivacy />

      {authEnabled && (
        <section>
          <h2 className="text-base font-semibold text-gray-300 mb-3 uppercase tracking-wider">Session Duration</h2>
          <div className="rounded-lg border border-gray-700 bg-gray-950">
            <div className="p-5">
              <div className="flex items-center gap-3 max-w-sm">
                <select
                  aria-label="Session duration"
                  value={sessionTtl}
                  onChange={e => { setSessionTtl(Number(e.target.value)); setTtlStatus(null) }}
                  className="px-3 py-1.5 bg-black border border-gray-700 rounded text-sm text-gray-200 focus:outline-none focus:border-teal-500 focus:ring-2 focus:ring-teal-500/20"
                >
                  <option value={1}>1 hour</option>
                  <option value={4}>4 hours</option>
                  <option value={8}>8 hours</option>
                  <option value={24}>1 day</option>
                  <option value={72}>3 days</option>
                  <option value={168}>7 days</option>
                  <option value={720}>30 days</option>
                </select>
                <button
                  onClick={handleSaveSessionTtl}
                  disabled={ttlSaving || sessionTtl === authStatus?.session_ttl_hours}
                  className={`px-3 py-1.5 rounded text-sm font-medium transition-colors ${
                    sessionTtl !== authStatus?.session_ttl_hours
                      ? 'bg-teal-600 hover:bg-teal-500 text-white'
                      : 'bg-gray-800 text-gray-500 cursor-not-allowed'
                  }`}
                >
                  {ttlSaving ? 'Saving...' : 'Save'}
                </button>
              </div>
              <p className="mt-2 text-sm text-gray-500">How long sessions remain valid before requiring re-login. Changes apply to new sessions only.</p>
            </div>
            {ttlStatus && (
              <div className="border-t border-gray-800 px-5 py-3 text-sm">
                {ttlStatus === 'saved'
                  ? <span role="status" className="text-emerald-400">Session duration updated</span>
                  : <span role="alert" className="text-red-400">Failed to save</span>}
              </div>
            )}
          </div>
        </section>
      )}

      {(!authEnabled || admin) && <ProxyTrust status={authStatus} admin={admin} />}
    </div>
  )
}

const PROXY_COMMAND = 'docker compose -f compose.gzeon.yml exec insights /app/venv/bin/python -m proxy_trust'

function ProxyTrust({ status, admin }) {
  const [token, setToken] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(false)
  const active = useRef(null)

  const cancel = useCallback(() => {
    if (!active.current) return
    const { controller, timer } = active.current
    active.current = null
    clearTimeout(timer)
    controller.abort()
  }, [])

  const hide = useCallback(() => {
    cancel()
    setToken('')
    setPending(false)
    setError(false)
  }, [cancel])

  useEffect(() => {
    const changed = () => { if (document.hidden) hide() }
    document.addEventListener('visibilitychange', changed)
    window.addEventListener('pagehide', hide)
    return () => {
      cancel()
      document.removeEventListener('visibilitychange', changed)
      window.removeEventListener('pagehide', hide)
    }
  }, [cancel, hide])

  async function reveal() {
    if (active.current || document.hidden || !admin || !status.is_https) return
    const controller = new AbortController()
    // Start the limit at the click, including time spent awaiting the server.
    active.current = { controller, timer: setTimeout(hide, 45000) }
    setPending(true)
    setError(false)
    try {
      const result = await fetchProxyToken({ signal: controller.signal })
      if (controller.signal.aborted) return
      if (document.hidden) return hide()
      if (typeof result?.token !== 'string' || !result.token) throw new Error()
      setToken(result.token)
      setPending(false)
    } catch {
      if (controller.signal.aborted) return
      cancel()
      setPending(false)
      setError(true)
    }
  }

  return (
    <section className="space-y-3 text-sm" aria-label="Reverse proxy trust">
      <h3 className="font-semibold">Reverse proxy trust</h3>
      <p className="muted">
        Direct HTTPS connections do not need a proxy header. For a TLS reverse proxy,
        configure <code>X-ULI-Proxy-Auth</code> to verify forwarded HTTPS and client addresses.
      </p>
      {status.proxy_trusted && status.is_https && <p className="text-emerald-400">Proxy header verified</p>}
      {!status.is_https && (
        <p className="text-yellow-400">HTTPS is not verified. Use the app’s HTTPS address or configure the proxy header, then reload.</p>
      )}
      <details open={!status.is_https} className="space-y-2">
        <summary className="cursor-pointer font-medium">Set up from the container terminal</summary>
        <p className="muted">
          On the server, run this command in the fork’s Compose directory. For other deployments, run
          {' '}<code>/app/venv/bin/python -m proxy_trust</code> in the running container’s interactive terminal.
        </p>
        <div className="flex items-center gap-2">
          <code className="select-all break-all">{PROXY_COMMAND}</code>
          {navigator.clipboard?.writeText && <CopyButton text={PROXY_COMMAND} />}
        </div>
        <p className="muted">
          Put the displayed header in your proxy configuration and reload the proxy.
          Keep the value private. Repeat setup if the application secret changes.
        </p>
      </details>
      {admin && status.is_https && (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <button type="button" className="console-button" onClick={token || pending ? hide : reveal}>
              {pending ? 'Cancel request' : token ? 'Hide token' : 'Reveal proxy token'}
            </button>
            <span className="muted" role="status">
              {pending ? 'Requesting token…' : 'Hides after 45 seconds or when you leave this tab.'}
            </span>
          </div>
          {error && <p role="alert">Could not retrieve the token. Retry or use the container terminal.</p>}
          {token && <ProxySnippets token={token} />}
        </>
      )}
    </section>
  )
}

function ProxySnippets({ token }) {
  const snippets = [
    ['Nginx', 'Add inside the location / block. In Nginx Proxy Manager, use Custom Locations for /.',
      `proxy_set_header X-ULI-Proxy-Auth "${token}";`],
    ['Caddy', 'Add inside your reverse_proxy block.', `header_up X-ULI-Proxy-Auth "${token}"`],
    ['Traefik', 'Add this Docker label and attach the uli-auth middleware to your router.',
      `traefik.http.middlewares.uli-auth.headers.customrequestheaders.X-ULI-Proxy-Auth=${token}`],
  ]
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-2">
        <code className="select-all break-all">{token}</code>
        {navigator.clipboard?.writeText && <CopyButton text={token} />}
      </div>
      {snippets.map(([name, description, line]) => (
        <details key={name} className="space-y-2">
          <summary className="cursor-pointer font-medium">{name}</summary>
          <p className="muted">{description}</p>
          <div className="flex items-center gap-2">
            <code className="select-all break-all">{line}</code>
            {navigator.clipboard?.writeText && <CopyButton text={line} />}
          </div>
        </details>
      ))}
    </div>
  )
}
