import { useEffect, useState } from 'react'
import { setSharedBrowser, sharedBrowser } from '../lib/preferences'

export default function BrowserPrivacy() {
  const [enabled, setEnabled] = useState(sharedBrowser)
  const [confirming, confirm] = useState(false)
  const [error, setError] = useState(false)
  useEffect(() => {
    const sync = () => setEnabled(sharedBrowser())
    window.addEventListener('storage', sync)
    return () => window.removeEventListener('storage', sync)
  }, [])
  function change(next) {
    setError(!setSharedBrowser(next))
    setEnabled(sharedBrowser())
    confirm(false)
  }
  return <section className="space-y-3 text-sm" aria-label="Browser privacy">
    <h3 className="font-semibold">Browser privacy</h3>
    <p className="muted">Dashboard and flow results stay in memory until you reload or sign out.
      On a shared browser, you can also forget search filters and map position.</p>
    <button type="button" role="switch" aria-checked={enabled} className="console-button"
      onClick={() => enabled ? change(false) : confirm(true)}>
      Shared browser <span aria-hidden="true">{enabled ? 'On' : 'Off'}</span>
    </button>
    {enabled && <p className="muted">Filters stay in this tab until reload or sign-out. Other open tabs should be reloaded.</p>}
    {confirming && !enabled && <div className="space-y-2">
      <p>Remove saved filters, selected views and map position here? This keeps your theme and server data, including saved views.</p>
      <div className="flex flex-wrap gap-2">
        <button className="console-button primary" onClick={() => change(true)}>Forget filters and enable</button>
        <button className="console-button" onClick={() => confirm(false)}>Cancel</button>
      </div>
    </div>}
    {error && <p role="alert">Browser storage is unavailable. Clearing saved filters could not be confirmed.</p>}
  </section>
}
