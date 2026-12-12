import { useLayoutEffect, useRef, useState } from 'react'
import { ExternalLink, X } from 'lucide-react'
import { fetchAllReleases } from '../api'
import './releaseNotes.css'

export function isNewerVersion(latest, current) {
  if (!latest || !current) return false
  const parse = v => {
    const clean = v.replace(/^v/, '')
    const [base, pre] = clean.split('-')
    const parts = base.split('.').map(Number)
    // stable (no pre-release) ranks higher than any beta
    // Local fork revisions are based on the stable upstream version.
    const preNum = pre && !pre.startsWith('gzeon.') ? parseInt(pre.split('.').pop(), 10) || 0 : Infinity
    return [...parts, preNum]
  }
  const [lMaj, lMin, lPatch, lPre] = parse(latest)
  const [cMaj, cMin, cPatch, cPre] = parse(current)
  if (lMaj !== cMaj) return lMaj > cMaj
  if (lMin !== cMin) return lMin > cMin
  if (lPatch !== cPatch) return lPatch > cPatch
  const lFork = /-gzeon\.(\d+)$/.exec(latest)
  const cFork = /-gzeon\.(\d+)$/.exec(current)
  if (lFork && cFork) return Number(lFork[1]) > Number(cFork[1])
  return lPre > cPre
}

// Render text as React nodes. No HTML, inline links, images or embeds from
// release bodies are loaded. A release can only link to its upstream page.
function Notes({ body }) {
  if (!body) return <p className="muted">There are no notes for this version.</p>
  return body.split(/\r?\n/).map((line, index) => {
    if (/^#{1,4} /.test(line)) return <h3 key={index}>{line.replace(/^#{1,4} /, '')}</h3>
    if (/^[-*] /.test(line)) return <p key={index} className="release-item">{line.slice(2)}</p>
    return line.trim() && <p key={index}>{line}</p>
  })
}

export default function ReleaseNotesModal({ latestRelease, onClose, currentVersion }) {
  const dialog = useRef(null)
  const request = useRef(null)
  const [releases, setReleases] = useState(null)
  const [loading, setLoading] = useState(false)
  const [failed, setFailed] = useState(false)
  const [source, setSource] = useState('local')
  const [selected, setSelected] = useState(null)
  const history = releases?.filter(r => source === 'extension' ? r.tag.startsWith('ext-v') : r.tag.startsWith('v'))
  const release = source === 'local' ? latestRelease?.local && latestRelease
    : history?.find(r => r.tag === selected) || history?.[0]

  useLayoutEffect(() => {
    const node = dialog.current
    if (node.showModal) node.showModal()
    else node.open = true
    return () => {
      request.current?.abort()
      node.close?.()
    }
  }, [])

  const loadHistory = async () => {
    if (request.current) return
    const controller = new AbortController()
    request.current = controller
    setLoading(true)
    setFailed(false)
    try {
      const results = await fetchAllReleases({ signal: controller.signal })
      if (controller.signal.aborted) return
      if (!Array.isArray(results)) throw new Error()
      const valid = results.filter(r => typeof r?.tag === 'string' && /^(ext-)?v\d[\w.-]{0,80}$/.test(r.tag)
        && typeof r.body === 'string')
      setReleases(valid)
      setSource(valid.some(r => r.tag.startsWith('v')) ? 'app' : 'extension')
    } catch {
      if (!controller.signal.aborted) setFailed(true)
    } finally {
      request.current = null
      if (!controller.signal.aborted) setLoading(false)
    }
  }

  return <dialog ref={dialog} aria-labelledby="release-notes-title" className="release-notes"
    onCancel={onClose} onClick={event => { if (event.target === event.currentTarget) onClose() }}>
    <div className="release-content">
      <header>
        <h2 id="release-notes-title">Release notes</h2>
        <button className="icon-button" type="button" aria-label="Close release notes" onClick={onClose}>
          <X size={18} aria-hidden="true" />
        </button>
      </header>
      {releases && <div className="segment-control" role="group" aria-label="Release history">
        {[['local', 'This build'], ['app', 'Upstream app'], ['extension', 'Extension']].map(([id, label]) =>
          <button type="button" key={id} aria-pressed={source === id}
            onClick={() => { setSource(id); setSelected(null) }}>{label}</button>)}
      </div>}
      {source === 'local' ? <p className="release-version">Installed build · {release?.tag || currentVersion}</p>
        : history?.length > 0 && <div className="release-selection">
          <select aria-label="Upstream version" className="console-button"
            value={release.tag} onChange={event => setSelected(event.target.value)}>
            {history.map(item => <option key={item.tag}>{item.tag}</option>)}
          </select>
          <a className="console-button" target="_blank" rel="noopener noreferrer"
            href={'https://github.com/jmasarweh/UniFi-Insights-Plus/releases/tag/' + encodeURIComponent(release.tag)}>
            GitHub <ExternalLink size={13} aria-hidden="true" />
          </a>
        </div>}
      <article key={release?.tag} tabIndex={0} aria-label="Release description">
        {source !== 'local' && <p className="muted">
          {source === 'app' && release && isNewerVersion(release.tag, currentVersion)
            ? 'This upstream version is newer than the base of your build.'
            : 'These upstream notes may differ from your installed build.'}
        </p>}
        {release ? <Notes body={release.body} /> : <p className="muted">No release notes available.</p>}
      </article>
      {!releases && <footer>
        <p className="muted">Optional history loads app and extension releases from GitHub.</p>
        {failed && <p role="alert">Could not load upstream releases. Your installed notes are still available.</p>}
        <button type="button" className="console-button" disabled={loading} onClick={loadHistory}>
          {loading ? 'Loading releases…' : failed ? 'Retry upstream history' : 'Load upstream history'}
        </button>
      </footer>}
    </div>
  </dialog>
}
