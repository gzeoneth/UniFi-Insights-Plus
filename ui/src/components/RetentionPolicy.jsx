import { useEffect, useState } from 'react'
import { apiFetch } from '../api'

const POLICY = '/api/config/retention/policy'
const GiB = 1024 ** 3
const types = [
  ['dns', 'DNS'], ['firewall', 'Firewall'], ['dhcp', 'DHCP'],
  ['wifi', 'Wi-Fi'], ['system', 'System'], ['unknown', 'Unknown type'],
]
const days = value => value == null ? 'Unavailable' : value + (value === 1 ? ' day' : ' days')

function Period({ name, label, value, fallback, onChange, required }) {
  return <label>{name}
    <input aria-label={label} type="number" min="1" max="3650" required={required}
      placeholder={required ? '' : fallback == null ? 'Inherit default' : 'Inherit ' + days(fallback)}
      value={value ?? ''} onChange={e => onChange(e.target.value === '' ? null : Number(e.target.value))} />
  </label>
}

function Summaries({ saving }) {
  const [range, setRange] = useState({ start: '', end: '' })
  const [summaries, setSummaries] = useState(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)
  function change(key, value) {
    setRange({ ...range, [key]: value })
    setError('')
    setSummaries(null)
  }
  async function load(event) {
    event.preventDefault()
    if (loading || saving) return
    setSummaries(null)
    setError('')
    const { start, end } = range
    if (start && end) {
      if (start > end) return setError('Choose an end date on or after the start date.')
      if (Date.parse(end) - Date.parse(start) > 365 * 86400000) return setError('Choose at most 366 days including both dates.')
    }
    setLoading(true)
    try {
      const params = new URLSearchParams(Object.entries(range).filter(([, v]) => v))
      setSummaries(await apiFetch(`/api/retention/summaries?${params}`))
    } catch (e) { setError(e.message) }
    finally { setLoading(false) }
  }
  return <div className="ops-panel ops-form">
    <div>
      <h3>Browse daily summaries</h3>
      <p className="ops-note">Summaries cover expired events removed by cleanup. They do not include current raw records.
        Choose up to 366 UTC days or leave both dates empty for the last 30 days.</p>
    </div>
    <form onSubmit={load} className="ops-dates">
      {['start', 'end'].map(key => <label key={key}>{key === 'start' ? 'From' : 'Through'} (UTC)
        <input type="date" aria-label={`Summary ${key} date`} disabled={loading} value={range[key]}
          onChange={e => change(key, e.target.value)} />
      </label>)}
      <button type="submit" className="console-button" disabled={loading || saving}>{loading ? 'Loading…' : 'Load summaries'}</button>
    </form>
    {error && <p role="alert" className="ops-bad">{error}</p>}
    {summaries && <>
      <p role="status" className="ops-note">
        {summaries.start && summaries.end && `${summaries.start} – ${summaries.end} UTC · `}
        {summaries.summaries.length ? `${summaries.summaries.length} summary rows` : 'No archived-event summaries in this period.'}
        {summaries.truncated && ' Results truncated. Choose a shorter period.'}
      </p>
      {summaries.summaries.length > 0 && <div className="overflow-x-auto">
        <table className="w-full text-left" aria-label="Daily summaries">
          <thead><tr>{['UTC day', 'Type', 'Action', 'Source', 'Rule', 'Events'].map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
          <tbody>{summaries.summaries.map((row, i) => <tr key={i}>
            <td>{row.day}</td><td>{row.event_source || row.log_type}</td><td>{row.rule_action || 'Unknown'}</td>
            <td>{row.source}</td><td>{row.grouped_by_rule ? row.rule_name || 'Unknown' : 'All rules'}</td><td>{row.event_count}</td>
          </tr>)}</tbody>
        </table>
      </div>}
    </>}
  </div>
}

export default function RetentionPolicy() {
  const [policy, setPolicy] = useState(null)
  const [saved, setSaved] = useState({})
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [saving, setSaving] = useState(false)
  const [attempt, setAttempt] = useState(0)

  useEffect(() => {
    let alive = true
    apiFetch(POLICY).then(data => {
      if (!alive) return
      setPolicy(data.policy)
      setSaved(data)
    }).catch(e => { if (alive) setError(e.message) })
    return () => { alive = false }
  }, [attempt])

  const edit = patch => {
    setPolicy(current => ({ ...current, ...patch }))
    setNotice('')
    setError('')
  }
  const check = (key, label) => <label className="ops-check">
    <input type="checkbox" checked={!!policy[key]} onChange={e => edit({ [key]: e.target.checked })} />{label}
  </label>
  const { inherited_general_days: general, inherited_dns_days: dns } = saved
  const security = policy?.security_days ?? general
  const conflict = policy?.enabled && security != null && policy.firewall_allow_days != null
    && security <= policy.firewall_allow_days

  async function save(event) {
    if (saving || !event.currentTarget.form.reportValidity()) return
    setSaving(true)
    setError('')
    setNotice('')
    try {
      const data = await apiFetch(POLICY, {
        method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(policy),
      })
      setSaved(data)
      setPolicy(data.policy)
      setNotice(data.policy.enabled ? 'Policy saved. It will be used by scheduled cleanup.' : 'Policy saved. Cleanup will use the default periods.')
    } catch (e) { setError(e.message) }
    finally { setSaving(false) }
  }

  return <section className="ops-screen" aria-label="Retention and archives">
    <div>
      <h2>Retention and archives</h2>
      <p className="ops-note">Saving does not immediately delete data. Shorter periods can remove older events at the next scheduled cleanup.</p>
    </div>
    {!policy && (!error ? <p role="status">Loading policy…</p> : <div className="ops-split">
      <p role="alert" className="ops-bad">{error}</p>
      <button type="button" className="console-button" onClick={() => { setError(''); setAttempt(attempt + 1) }}>Retry</button>
    </div>)}
    {policy && <form className="ops-form" onSubmit={event => event.preventDefault()}>
      <fieldset className="ops-form" disabled={saving}>
        <div className="ops-panel ops-form">
          <div className="ops-split">
            <h3>Event retention in days</h3>
            {check('enabled', 'Enable retention overrides')}
          </div>
          <p className="ops-note">
            Defaults · General {days(general)} · DNS {days(dns)}. Leave a field empty to inherit its period.
            {!policy.enabled && ' Overrides, archiving and summary collection are inactive until enabled.'}
          </p>
          <div className="ops-periods">
            <Period name="Security events" label="Security events: days" value={policy.security_days}
              fallback={general} onChange={value => edit({ security_days: value })} />
            <Period name="Allowed firewall events" label="Allowed firewall events: days" value={policy.firewall_allow_days}
              fallback={policy.type_days.firewall ?? general} onChange={value => edit({ firewall_allow_days: value })} />
            {types.map(([key, name]) => <Period key={key} name={name} label={`${key} retention days`} value={policy.type_days[key]}
              fallback={key === 'dns' ? dns : general} onChange={value => {
                const next = { ...policy.type_days }
                if (value == null) delete next[key]
                else next[key] = value
                edit({ type_days: next })
              }} />)}
          </div>
          <p className={conflict ? 'ops-alert' : 'ops-note'}>
            IPS events always use the security period. It must exceed any explicit period for allowed firewall events.
            {conflict && ` Increase security retention above ${days(policy.firewall_allow_days)} or shorten the allowed period.`}
          </p>
        </div>
        <div className="ops-duo">
          <div className="ops-panel ops-form">
            <h3>Daily summaries</h3>
            {check('summaries_enabled', 'Keep daily summaries')}
            {check('summary_group_by_rule', 'Group summaries by rule')}
            <Period name="Summary retention (days)" label="Summary retention: days" value={policy.summary_retention_days}
              required onChange={value => edit({ summary_retention_days: value })} />
          </div>
          <div className="ops-panel ops-form">
            <h3>Private archive</h3>
            {check('archives_enabled', 'Archive expired records before deletion')}
            <div className="ops-archive">
              <label>Archive directory<input required value={policy.archive_directory}
                onChange={e => edit({ archive_directory: e.target.value })} /></label>
              <label>Archive budget (GiB)<input aria-label="Archive budget GiB" type="number" required
                min={1024 / GiB} max={1024 ** 2} step="any" value={policy.archive_max_bytes == null ? '' : policy.archive_max_bytes / GiB}
                onChange={e => edit({ archive_max_bytes: e.target.value === '' ? null : Math.round(Number(e.target.value) * GiB) })} /></label>
            </div>
            <p className="ops-note">Use a persistent private mount. A failed or full archive stops affected cleanup.
              Remove archive files manually when appropriate.</p>
          </div>
        </div>
      </fieldset>
      <div className="ops-actions">
        <button type="button" className="console-button primary" disabled={saving} onClick={save}>{saving ? 'Saving…' : 'Save policy'}</button>
        {policy !== saved.policy && <button type="button" className="console-button" disabled={saving}
          onClick={() => { setPolicy(saved.policy); setError(''); setNotice('') }}>Discard edits</button>}
        {error && <p role="alert" className="ops-bad">{error}</p>}
        {notice && <p role="status" className="ops-good">{notice}</p>}
      </div>
    </form>}
    <Summaries saving={saving} />
  </section>
}
