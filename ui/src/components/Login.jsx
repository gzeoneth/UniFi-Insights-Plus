import { useState } from 'react'
import { authLogin } from '../api'
import { Eye, EyeOff } from 'lucide-react'
import { Brand } from './ConsoleHeader'

export default function Login({ onSuccess, isHttps, proxyTrusted, isEmbedded, version }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  const [showPassword, setShowPassword] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    // Password is intentionally not trimmed — leading/trailing whitespace may be
    // part of the password. Only username is trimmed.
    if (!isHttps || loading || !username.trim() || !password) return
    setError('')
    setLoading(true)
    try {
      await authLogin(username.trim(), password)
      onSuccess()
    } catch (err) {
      setError(err.message || 'Login failed')
    } finally {
      setLoading(false)
    }
  }

  return <main className="min-h-dvh flex items-center justify-center px-4 py-6">
    <div className="login-panel">
      <div className="flex items-center justify-between gap-2">
        {!isEmbedded && <Brand />}
        {version && <span className="text-xs muted">v{version}</span>}
      </div>
      <h1 className="text-2xl tracking-tight font-semibold mt-7 mb-5">Sign in</h1>
      {!isHttps && <p role="alert" className="rounded-lg px-3 py-3 mb-5 text-sm text-amber-300 bg-amber-500/10">
            {proxyTrusted === false
              ? isEmbedded
                ? 'Unable to verify a secure connection. Your browser extension may still be configured to use HTTP. Update the extension\'s server URL to use HTTPS, or check your reverse proxy configuration.'
                : 'Authentication requires HTTPS. Use the app\'s HTTPS address or a TLS reverse proxy. If you already use a reverse proxy, check its X-ULI-Proxy-Auth header.'
              : 'Authentication requires HTTPS. Use the app\'s HTTPS address or enable TLS on your reverse proxy.'}
      </p>}
      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="login-username">Username</label>
          <input id="login-username" type="text" value={username} onChange={e => setUsername(e.target.value)}
            disabled={!isHttps || loading} autoFocus={isHttps} autoComplete="username" />
        </div>
        <div>
          <label htmlFor="login-password">Password</label>
          <div className="relative">
            <input id="login-password" type={showPassword ? 'text' : 'password'} value={password}
              onChange={e => setPassword(e.target.value)} disabled={!isHttps || loading} autoComplete="current-password" />
            <button type="button" disabled={!isHttps || loading} onClick={() => setShowPassword(v => !v)}
              aria-label={showPassword ? 'Hide password' : 'Show password'} className="icon-button absolute top-1 right-1">
              {showPassword ? <EyeOff size={17} /> : <Eye size={17} />}
            </button>
          </div>
        </div>
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        <button type="submit" disabled={!isHttps || loading || !username.trim() || !password}
          className="console-button primary w-full min-h-11 font-semibold">
          {loading ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </div>
  </main>
}
