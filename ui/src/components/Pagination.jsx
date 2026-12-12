import { lazy, Suspense, useState } from 'react'
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react'
import { formatNumber } from '../utils'
import { LOG_PAGE_SIZES } from '../lib/pageSizes'

const ReleaseNotesModal = lazy(() => import('./ReleaseNotesModal'))

export default function Pagination({ page, pages, total, perPage, onChange, onPerPageChange, version, latestRelease, rowCount, hasMore, cursorMode = false, loading = false, failed = false }) {
  const start = (page - 1) * perPage + 1
  const knownTotal = typeof total === 'number'
  const end = knownTotal ? Math.min(page * perPage, total) : start + (rowCount || 0) - 1
  const canNext = hasMore ?? (pages != null && page < pages)
  const [showNotes, setShowNotes] = useState(false)

  return (
    <>
      <div className="log-pagination">
        <span className="log-range">
          {failed ? 'Page unavailable' : loading ? 'Loading events…' : knownTotal
            ? total > 0 ? `${formatNumber(start)}–${formatNumber(end)} of ${formatNumber(total)}` : 'No results'
            : rowCount > 0 ? `${formatNumber(start)}–${formatNumber(end)} · total not counted` : 'No events on this page · total not counted'}
        </span>
        {version && (
          <div className="log-release flex items-center gap-1.5">
            <span>v{version}</span>
            {latestRelease?.local && <button type="button" aria-haspopup="dialog"
              className="hover:underline text-[var(--accent)]" onClick={() => setShowNotes(true)}>
              Release notes
            </button>}
          </div>
        )}
        <div className="log-nav">
          {onPerPageChange && <label className="flex items-center gap-2 mr-2">
            <span>Rows per page</span>
            <select aria-label="Rows per page" value={perPage} onChange={event => onPerPageChange(Number(event.target.value))}
              className="bg-gray-950 border border-gray-700 rounded px-1.5 py-1 text-xs text-gray-200 focus:outline-none focus:ring-2 focus:ring-teal-500/40">
              {LOG_PAGE_SIZES.map(size => <option key={size} value={size}>{size.toLocaleString()}</option>)}
            </select>
          </label>}
          <button
            aria-label="First page"
            disabled={loading || page <= 1}
            onClick={() => onChange(1)}
            className="log-tool"
          >
            <ChevronsLeft size={15} aria-hidden="true" />
          </button>
          <button
            aria-label="Previous page"
            disabled={loading || page <= 1}
            onClick={() => onChange(page - 1)}
            className="log-tool"
          >
            <ChevronLeft size={15} aria-hidden="true" />
          </button>
          <span className="px-2">
            {pages == null ? `Page ${page}` : `${page} / ${pages || 1}`}
          </span>
          <button
            aria-label="Next page"
            disabled={loading || !canNext}
            onClick={() => onChange(page + 1)}
            className="log-tool"
          >
            <ChevronRight size={15} aria-hidden="true" />
          </button>
          {!cursorMode && pages != null && <button
            aria-label="Last page"
            disabled={loading || !canNext}
            onClick={() => onChange(pages)}
            className="log-tool"
          >
            <ChevronsRight size={15} aria-hidden="true" />
          </button>}
        </div>
      </div>

      {showNotes && latestRelease && (
        <Suspense fallback={<span role="status">Opening release notes…</span>}>
          <ReleaseNotesModal latestRelease={latestRelease} onClose={() => setShowNotes(false)} currentVersion={version} />
        </Suspense>
      )}
    </>
  )
}
