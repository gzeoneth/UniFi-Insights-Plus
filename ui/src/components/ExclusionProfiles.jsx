import { ChevronDown, ListMinus, X } from 'lucide-react'
import { createContext, useCallback, useContext, useMemo, useEffect, useRef, useState } from 'react'
import { createSavedView, deleteSavedView, fetchSavedViews, fetchExclusionPreview } from '../api'
import { FILTER_FIELDS, isValidFilterRules } from './FieldFilters'
import { readPreference, removePreference, writePreference, writeTextPreference } from '../lib/preferences'
import usePreference from '../hooks/usePreference'

export const EXCLUSION_DEFAULT_KEY = 'unifi-log-insight:exclusion-default'
export const EXCLUSION_SELECTION_KEY = 'unifi-log-insight:exclusion-selection'
const ExclusionContext = createContext({ excludeGroups: null, openDraft: () => {}, activeName: null })
const style = 'console-button'
const fields = [
  ['rule_name_exact', 'Exact recorded rule ID / name'],
  ['rule_desc_exact', 'Exact recorded rule description'],
  ['hostname_exact', 'Exact gateway hostname'],
  ...FILTER_FIELDS,
]

export function validExclusionGroups(groups) {
  return Array.isArray(groups) && groups.length > 0 && groups.length <= 12
    && JSON.stringify(groups).length <= 16384
    && groups.reduce((n, g) => n + (g?.conditions?.length || 0), 0) <= 48
    && groups.every(g => g && Object.keys(g).every(key => ['name', 'conditions'].includes(key))
      && (g.name === undefined || (typeof g.name === 'string' && g.name.length <= 100))
      && Array.isArray(g.conditions) && g.conditions.length > 0 && g.conditions.length <= 8
      && isValidFilterRules(g.conditions))
}

export function ruleExclusionGroup(row) {
  if (row.rule_action !== 'allow' || !row.rule_name?.trim() || !row.hostname?.trim()
    || ['ips', 'unifi_ips'].includes(row.event_source) || row.ips_signature_id) return null
  const conditions = [
    { field: 'rule_name_exact', operator: 'include', value: row.rule_name },
    { field: 'hostname_exact', operator: 'include', value: row.hostname },
    { field: 'rule_action', operator: 'include', value: 'allow' },
  ]
  if (row.rule_desc?.trim()) conditions.push({ field: 'rule_desc_exact', operator: 'include', value: row.rule_desc })
  return { name: (row.rule_desc || row.rule_name).slice(0, 100), conditions }
}

export function useExclusionProfile() { return useContext(ExclusionContext) }

export function ExclusionCounts({ counts, unknown = false }) {
  if (!counts && !unknown) return null
  const count = value => typeof value === 'number' ? value.toLocaleString() : 'Not counted'
  return <p className="text-xs text-gray-400" aria-label="View event counts">
    {counts ? <>{count(counts.visible)} visible · {count(counts.hidden)} hidden by profile · {count(counts.total)} matching events before profile</>
      : 'Profile applied · visible and hidden totals not counted. Use Count matching events for exact totals.'}
  </p>
}

function storedDefault() {
  return String(readPreference(EXCLUSION_DEFAULT_KEY, '', value => /^\d{1,20}$/.test(String(value))))
}

function readSelection() {
  return readPreference(EXCLUSION_SELECTION_KEY, undefined, value => value === null
    || (value && typeof value === 'object' && !Array.isArray(value)
      && ((Object.keys(value).length === 1 && typeof value.id === 'string' && /^\d{1,20}$/.test(value.id))
        || (Object.keys(value).every(key => ['name', 'groups'].includes(key))
          && typeof value.name === 'string' && value.name.length <= 100 && validExclusionGroups(value.groups)))))
}

function unsavedSelection(value) {
  return value?.groups ? { name: value.name, filters: { view_type: 'exclusions', exclude_groups: value.groups } } : null
}

export function ExclusionProfileProvider({ children }) {
  const [profiles, setProfiles] = useState([])
  const [initialSelection] = useState(readSelection)
  const [active, setActive] = useState(() => unsavedSelection(initialSelection))
  const activeRef = useRef(active)
  activeRef.current = active
  const [showAll, setShowAll] = usePreference('unifi-log-insight:exclusions-show-all', false, value => typeof value === 'boolean')
  const [defaultId, setDefaultId] = useState(storedDefault)
  const [restoring, setRestoring] = useState(() => Boolean(!showAll &&
    (initialSelection === undefined ? defaultId : initialSelection?.id)))
  const defaultIdRef = useRef(defaultId)
  const [editor, setEditor] = useState(null)
  const [error, setError] = useState('')
  const selectionRevision = useRef(0)
  const listRevision = useRef(0)
  useEffect(() => {
    let cancelled = false
    const selection = selectionRevision.current, list = listRevision.current
    fetchSavedViews().then(result => {
      if (cancelled) return
      const profiles = (result.views || []).filter(v => v.filters?.view_type === 'exclusions')
      if (listRevision.current === list) setProfiles(profiles)
      const id = initialSelection === undefined ? storedDefault() : initialSelection?.id
      if (id && selectionRevision.current === selection) {
        const profile = profiles.find(v => String(v.id) === id)
        if (profile && validExclusionGroups(profile.filters.exclude_groups)) { activeRef.current = profile; setActive(profile) }
        else setError('The browser default profile is unavailable. Showing all events.')
      }
    }).catch(e => {
      if (!cancelled && selectionRevision.current === selection && listRevision.current === list) {
        setError(initialSelection?.groups
          ? `Could not refresh saved profiles: ${e.message}. Your applied browser profile remains active.`
          : `Could not load exclusion profiles: ${e.message}. Showing all events.`)
      }
    }).finally(() => { if (!cancelled) setRestoring(false) })
    return () => { cancelled = true }
  }, [])
  const chooseProfile = value => {
    setRestoring(false)
    selectionRevision.current++
    const next = typeof value === 'function' ? value(activeRef.current) : value
    activeRef.current = next
    setActive(next)
    // Saved definitions are loaded fresh by ID. An applied unsaved profile is a
    // user filter choice; retain its conditions without saving a server record.
    const selection = next?.id ? { id: String(next.id) }
      : next && validExclusionGroups(next.filters?.exclude_groups)
        ? { name: next.name.slice(0, 100), groups: next.filters.exclude_groups } : null
    writePreference(EXCLUSION_SELECTION_KEY, selection)
  }
  const updateProfiles = value => { listRevision.current++; setProfiles(value) }
  const rememberDefault = id => {
    const saved = id ? writeTextPreference(EXCLUSION_DEFAULT_KEY, String(id)) : removePreference(EXCLUSION_DEFAULT_KEY)
    if (!saved) { setError('This browser could not save the default profile.'); return }
    defaultIdRef.current = id
    setDefaultId(id)
  }
  const clearDefaultFor = id => { if (defaultIdRef.current === id) rememberDefault('') }
  const openDraft = useCallback((row, filters = {}) => {
    const group = ruleExclusionGroup(row)
    if (!group) return
    setEditor({ groups: [...(active?.filters.exclude_groups || []), group], name: '', scope: filters })
  }, [active])
  const excludeGroups = useMemo(() => !showAll && active ? JSON.stringify(active.filters.exclude_groups) : null, [showAll, active])
  return <ExclusionContext.Provider value={{ profiles, restoring, setProfiles: updateProfiles, active, setActive: chooseProfile, showAll, setShowAll,
    defaultId, rememberDefault, clearDefaultFor, editor, setEditor, error, setError, excludeGroups,
    activeName: active?.name || null, openDraft }}>{children}</ExclusionContext.Provider>
}

// A restored profile needs a fresh server definition. Do not start an
// unfiltered table or chart query while that definition is in flight.
export function ProfileGate({ activeTab, children }) {
  const { restoring, setActive } = useExclusionProfile()
  if (restoring && ['logs', 'flow-view', 'dashboard', 'rules'].includes(activeTab)) {
    return <div role="status" className="p-5 muted text-sm flex items-center gap-3 flex-wrap">
      Restoring view exclusions…
      <button className="console-button" onClick={() => setActive(null)}>Continue without exclusions</button>
    </div>
  }
  return children
}

export function ProfileNotice({ activeTab }) {
  const ctx = useExclusionProfile()
  if (activeTab === 'threat-map' || !ctx.error) return null
  return <div className="flex items-center gap-3 justify-between text-xs text-amber-300 px-4 py-1 bg-amber-500/10" role="alert">
    {ctx.error}
    <button onClick={() => ctx.setError('')} className="icon-button" aria-label="Dismiss profile notice"><X size={16} /></button>
  </div>
}

export default function ExclusionProfiles({ activeTab }) {
  const ctx = useExclusionProfile()
  const [selected, setSelected] = usePreference('unifi-log-insight:exclusion-picker', '', value => typeof value === 'string' && /^\d*$/.test(value))
  const [busy, setBusy] = useState(false)
  const [open, setOpen] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const trigger = useRef(null)
  const container = useRef(null)
  const chosen = ctx.profiles.find(v => String(v.id) === selected)
  useEffect(() => { setOpen(false) }, [activeTab])
  useEffect(() => {
    if (!open) { setConfirmDelete(false); return }
    const outside = event => { if (!container.current?.contains(event.target)) setOpen(false) }
    document.addEventListener('pointerdown', outside)
    document.addEventListener('focusin', outside)
    return () => {
      document.removeEventListener('pointerdown', outside)
      document.removeEventListener('focusin', outside)
    }
  }, [open])
  if (activeTab === 'threat-map') return null
  const edit = draft => {
    trigger.current.focus()
    setOpen(false)
    ctx.setEditor(draft)
  }
  const remove = async () => {
    ctx.setError(''); setBusy(true)
    try {
      await deleteSavedView(selected)
      ctx.setProfiles(current => current.filter(v => String(v.id) !== selected))
      ctx.setActive(current => String(current?.id) === selected ? null : current)
      ctx.clearDefaultFor(selected)
      setSelected(current => current === selected ? '' : current)
    } catch (e) { ctx.setError(e.message) } finally { setBusy(false) }
  }
  const label = ctx.active ? ctx.showAll ? 'Bypassed' : ctx.active.name : 'Exclusions'
  return <div className="exclusion-menu" ref={container} onKeyDown={event => {
    if (event.key === 'Escape' && open) { setOpen(false); trigger.current.focus() }
  }}>
    <button className="profile-trigger" ref={trigger} aria-label="View exclusions" aria-expanded={open}
      data-profile={ctx.active ? ctx.showAll ? 'bypassed' : 'active' : undefined}
      title={ctx.active ? `Exclusions · ${ctx.active.name}${ctx.showAll ? ' (bypassed)' : ''}` : 'View exclusions'} onClick={() => setOpen(v => !v)}>
      <ListMinus size={17} /><span>{label}</span><ChevronDown size={13} />
    </button>
    {open && <section aria-label="View exclusion profiles" className="console-popover">
      <div className="flex items-center justify-between">
        <h2>View exclusions</h2>
        <button className="icon-button" aria-label="Close exclusions" onClick={() => { setOpen(false); trigger.current.focus() }}><X size={16} /></button>
      </div>
      {ctx.active && <div className="space-y-2 rounded-lg p-3 bg-gray-800/50">
        <strong className="break-words">{ctx.active.name}</strong>
        <label className="flex gap-2 items-center"><input type="checkbox" checked={ctx.showAll}
          onChange={e => ctx.setShowAll(e.target.checked)} /> Show all (ignore profile)</label>
        <div className="flex gap-2 flex-wrap">
          {ctx.active.id && String(ctx.active.id) !== ctx.defaultId && <button className={style}
            onClick={() => ctx.rememberDefault(String(ctx.active.id))}>Make default in this browser</button>}
          <button className={style} onClick={() => ctx.setActive(null)}>Remove from view</button>
        </div>
      </div>}
      <p className="muted">Profiles hide matching events in logs, rule usage, charts and exports. Raw logs, Security and the threat map stay unchanged. IPS detections remain visible.</p>
      {ctx.profiles.length > 0 && <>
        <select className="console-button w-full" aria-label="Exclusion profile" value={chosen ? selected : ''}
          onChange={e => { setSelected(e.target.value); setConfirmDelete(false) }}>
          <option value="">Saved exclusion profiles</option>
          {ctx.profiles.map(v => <option key={v.id} value={v.id}>{v.name}{String(v.id) === ctx.defaultId ? ' — default in this browser' : ''}</option>)}
        </select>
        {confirmDelete && chosen && <p role="alert" className="break-words">Delete “{chosen.name}” from saved profiles?</p>}
      </>}
      <div className="flex flex-wrap items-center gap-2">
        {chosen && !confirmDelete && <button className="console-button primary" onClick={() => {
          if (validExclusionGroups(chosen.filters.exclude_groups)) edit({ groups: chosen.filters.exclude_groups,
            name: chosen.name, profile: chosen, scope: { time_range: '24h' } })
          else ctx.setError('This profile is invalid. It has not been applied.')
        }}>Load and preview</button>}
        {confirmDelete ? <button className={style} onClick={() => setConfirmDelete(false)}>Cancel</button>
          : <button className={style} onClick={() => edit({ groups: [], name: '', scope: { time_range: '24h' } })}>New profile</button>}
        {chosen && <button className="console-button danger" disabled={busy}
          onClick={() => { if (confirmDelete) { setConfirmDelete(false); remove() } else setConfirmDelete(true) }}>
          {confirmDelete ? 'Confirm delete' : 'Delete profile'}
        </button>}
        {ctx.defaultId && <button className={style} onClick={() => ctx.rememberDefault('')}>Clear browser default</button>}
      </div>
    </section>}
    {ctx.editor && <ExclusionEditor key={JSON.stringify(ctx.editor)} draft={ctx.editor} onClose={() => ctx.setEditor(null)} />}
  </div>
}

function ExclusionEditor({ draft, onClose }) {
  const ctx = useExclusionProfile()
  const [groups, setGroups] = useState(() => structuredClone(draft.groups))
  const [name, setName] = useState(draft.name)
  const [preview, setPreview] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const generation = useRef(0)
  const dialogRef = useRef(null)
  useEffect(() => () => { generation.current++ }, [])
  useEffect(() => {
    const previousFocus = document.activeElement
    const dialog = dialogRef.current
    dialog?.querySelector('button')?.focus()
    const keyboard = event => {
      if (event.key === 'Escape') { event.preventDefault(); onClose() }
      if (event.key !== 'Tab') return
      const controls = [...dialog.querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled)')]
      const first = controls[0], last = controls[controls.length - 1]
      if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last?.focus() }
      if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first?.focus() }
    }
    dialog?.addEventListener('keydown', keyboard)
    return () => { dialog?.removeEventListener('keydown', keyboard); previousFocus?.focus() }
  }, []) // The editor is remounted for each draft.
  const change = next => { generation.current++; setGroups(next); setPreview(null); setBusy(false); setError('') }
  const updateGroup = (i, patch) => change(groups.map((g, j) => j === i ? { ...g, ...patch } : g))
  const updateCondition = (i, j, patch) => updateGroup(i, { conditions: groups[i].conditions.map((c, k) => j === k ? { ...c, ...patch } : c) })
  const valid = validExclusionGroups(groups)
  const scope = { ...draft.scope }
  for (const key of ['exclude_groups', 'page', 'per_page', 'sort', 'order']) delete scope[key]
  if (!scope.time_range && !scope.time_from && !scope.time_to) scope.time_range = '24h'
  const runPreview = async () => {
    const epoch = ++generation.current
    setBusy(true); setPreview(null); setError('')
    try {
      const result = await fetchExclusionPreview({ ...scope, exclude_groups: JSON.stringify(groups) })
      if (generation.current === epoch) setPreview(result)
    } catch (e) { if (generation.current === epoch) setError(e.message) }
    finally { if (generation.current === epoch) setBusy(false) }
  }
  const apply = async save => {
    if (!preview || !valid) return
    const epoch = ++generation.current
    setBusy(true); setError('')
    try {
      let profile = draft.profile && JSON.stringify(groups) === JSON.stringify(draft.profile.filters.exclude_groups)
        ? draft.profile : { name: name.trim() || 'Unsaved profile', filters: { view_type: 'exclusions', exclude_groups: groups } }
      if (save) {
        const saved = await createSavedView(name.trim(), { view_type: 'exclusions', exclude_groups: groups })
        const result = await fetchSavedViews()
        if (generation.current !== epoch) return
        const list = (result.views || []).filter(v => v.filters?.view_type === 'exclusions')
        ctx.setProfiles(list)
        profile = saved?.id ? saved : list.find(v => v.name === name.trim() && JSON.stringify(v.filters.exclude_groups) === JSON.stringify(groups)) || profile
      }
      ctx.setActive(profile); ctx.setShowAll(false); ctx.setError(''); onClose()
    } catch (e) { if (generation.current === epoch) setError(e.message) }
    finally { if (generation.current === epoch) setBusy(false) }
  }
  const total = groups.reduce((n, g) => n + (g.conditions?.length || 0), 0)
  return <div role="dialog" aria-label="Edit exclusion profile" aria-modal="true" className="fixed inset-0 z-50 bg-black/70 flex items-center justify-center p-4">
    <section ref={dialogRef} className="w-full max-w-4xl max-h-[85vh] overflow-y-auto rounded-xl border border-gray-700 bg-gray-900 p-5 space-y-4 text-sm">
      <div className="flex justify-between items-center"><h2 className="font-semibold text-gray-100">Preview view exclusions</h2><button className={style} onClick={onClose}>Close editor</button></div>
      <p className="text-sm text-gray-400">Hide an event when every condition in any one group matches. Exact fields are case-sensitive and treat commas as literal text. An exact Matches condition requires a recorded value. IPS detections are retained.</p>
      <input className={style} aria-label="Exclusion profile name" value={name} maxLength={100} onChange={e => setName(e.target.value)} placeholder="Profile name" />
      {groups.map((g, i) => <fieldset key={i} className="border border-gray-700 rounded p-3 space-y-2">
        <legend className="text-sm text-gray-300">Group {i + 1} — all conditions match</legend>
        <div className="flex gap-2 flex-wrap"><input className={`${style} flex-1 min-w-0`} aria-label={`Group ${i + 1} name`} maxLength={100} value={g.name || ''} onChange={e => updateGroup(i, { name: e.target.value })} placeholder="Optional group name" /><button className={style} onClick={() => change(groups.filter((_, j) => i !== j))}>Remove group {i + 1}</button></div>
        {g.conditions.map((c, j) => <div key={j} className="flex flex-wrap gap-2">
          <select className={style} aria-label={`Group ${i + 1} field ${j + 1}`} value={c.field} onChange={e => updateCondition(i, j, { field: e.target.value })}>{fields.map(([f, label]) => <option key={f} value={f}>{label}</option>)}</select>
          <select className={style} aria-label={`Group ${i + 1} operator ${j + 1}`} value={c.operator} onChange={e => updateCondition(i, j, { operator: e.target.value })}><option value="include">Matches</option><option value="exclude">Does not match</option><option value="present">Has value</option><option value="missing">Missing value</option></select>
          {!['present', 'missing'].includes(c.operator) && <input className={`${style} flex-1 min-w-40`} aria-label={`Group ${i + 1} value ${j + 1}`} maxLength={1024} value={c.value || ''} onChange={e => updateCondition(i, j, { value: e.target.value })} />}
          <button className={style} aria-label={`Remove group ${i + 1} condition ${j + 1}`} onClick={() => updateGroup(i, { conditions: g.conditions.filter((_, k) => j !== k) })}>Remove</button>
        </div>)}
        <button className={style} disabled={g.conditions.length >= 8 || total >= 48} onClick={() => updateGroup(i, { conditions: [...g.conditions, { field: 'rule_name_exact', operator: 'include', value: '' }] })}>Add condition to group {i + 1}</button>
      </fieldset>)}
      <button className={style} disabled={groups.length >= 12 || total >= 48} onClick={() => change([...groups, { name: '', conditions: [{ field: 'rule_name_exact', operator: 'include', value: '' }] }])}>Add exclusion group</button>
      <p className="text-xs text-gray-400">Preview scope: {scope.time_from || scope.time_to ? `${scope.time_from || 'start'} to ${scope.time_to || 'now'}` : `last ${scope.time_range}`}{Object.keys(scope).some(k => !k.startsWith('time_') && scope[k]) ? ', with the source view’s filters' : ''}. Counts describe this window, not future events.</p>
      <div className="flex gap-2 flex-wrap"><button className="console-button primary" disabled={!valid || busy} onClick={runPreview}>{busy ? 'Working…' : 'Preview matches'}</button><button className={style} disabled={!preview || !valid || busy} onClick={() => apply(false)}>Apply previewed profile</button><button className={style} disabled={!preview || !valid || !name.trim() || busy} onClick={() => apply(true)}>Save as new profile and apply</button></div>
      {preview && <div className="space-y-2"><ExclusionCounts counts={preview.view_counts} /><p className="text-xs text-gray-400">Sample events that would be hidden (up to 5):</p><ul className="text-xs text-gray-300 space-y-1">{(preview.examples || []).map((row, i) => <li key={row.id || i}>{row.timestamp} · {row.hostname || 'Unknown gateway'} · {row.rule_desc || row.rule_name || row.log_type || 'Event'} · {row.rule_action || 'Unknown action'}</li>)}</ul></div>}
      {error && <p role="alert" className="text-red-400 text-sm">{error}</p>}
    </section>
  </div>
}
