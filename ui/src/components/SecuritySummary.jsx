import { memo } from 'react'
import { Shield } from 'lucide-react'
import { fetchSecuritySummary } from '../api'
import { formatNumber } from '../utils'
import { CACHE_TTL_MS } from '../lib/sessionCache'
import useSerializedPoll from '../hooks/useSerializedPoll'

const COUNTERS = [
  ['ips_blocked', 'IPS blocked', 'text-red-400'],
  ['ips_allowed', 'IPS allowed', 'text-amber-400'],
  ['ips_unknown', 'IPS action unknown', 'text-gray-300'],
  ['firewall_blocks', 'Firewall blocks', 'text-red-300'],
  ['reputation_alerts', 'IP reputation >50', 'text-amber-400'],
]

export default function SecuritySummary({ timeRange = '24h', timeFrom, timeTo }) {
  const { data, error, refresh } = useSerializedPoll({
    params: { time_range: timeRange, time_from: timeFrom, time_to: timeTo },
    fetcher: fetchSecuritySummary, intervalMs: CACHE_TTL_MS,
  })
  return <SecuritySummaryContent data={data} error={error} refresh={refresh} />
}

function emptySignatures(data) {
  if (data.unparsed_cef_threats > 0) return 'No parsed IPS signatures in this time range.'
  if (data.ips_blocked > 0 || data.ips_allowed > 0 || data.ips_unknown > 0) {
    return 'Signature details unavailable for these IPS events.'
  }
  return 'No IPS events in this time range.'
}

// On the dashboard this is fed by the shared queue, so a wide security query
// cannot overlap the traffic scans. It never inherits traffic exclusions.
export const SecuritySummaryContent = memo(function SecuritySummaryContent({ data, error, refresh, filtered }) {
  return (
    <section aria-label="Security events" className="dash-card">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
        <h2 className="dash-title"><Shield aria-hidden="true" size={16} /> Security events</h2>
        {filtered && <span className="dash-note">Includes events hidden by the traffic profile</span>}
      </div>
      {error ? (
        <div role="alert" className="text-sm text-red-400 flex items-center gap-3">
          <span>Security summary could not be loaded.</span>
          <button type="button" onClick={() => refresh()} className="dash-link">Retry</button>
        </div>
      ) : !data ? (
        <div role="status" className="text-sm text-gray-400">Loading security events…</div>
      ) : (
        <>
          {data.unparsed_cef_threats > 0 && <p role="alert" className="text-sm text-amber-300 mb-3">
            {formatNumber(data.unparsed_cef_threats)} retained CEF threat candidates have not been parsed into IPS fields and are not included in the IPS counters below. Search Log Stream for “CEF:” with all log types selected to inspect them. Historical records need a reparse or backfill before their threat details can be confirmed.
          </p>}
          <dl className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-5 gap-3">
            {COUNTERS.map(([key, label, color]) => (
              <div key={key}>
                <dt className="dash-note">{label}</dt>
                <dd className={`text-lg font-semibold ${data[key] ? color : ''}`}>{formatNumber(data[key] ?? 0)}</dd>
              </div>
            ))}
          </dl>
          <p className="dash-note mt-3">
            Firewall blocks exclude IPS events. IP reputation counts logs with an AbuseIPDB score above 50 and can overlap with IPS events.
          </p>
          {!data.top_signatures?.length ? (
            <p className="dash-note mt-1">{emptySignatures(data)}</p>
          ) : (
            <details className="mt-3" open>
              <summary className="text-sm font-medium cursor-pointer">Top IPS signatures</summary>
              <div className="overflow-x-auto mt-3">
                <table className="dash-signatures w-full text-xs text-left">
                  <thead className="dash-note">
                    <tr>
                      <th scope="col" className="pb-2 pr-3 font-medium">Signature</th>
                      <th scope="col" className="pb-2 pr-3 font-medium">Events</th>
                      <th scope="col" className="pb-2 pr-3 font-medium">Latest risk / severity</th>
                      <th scope="col" className="pb-2 font-medium">Last seen</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.top_signatures.map(item => (
                      <tr key={JSON.stringify([item.ips_signature_id, item.ips_signature])} className="border-t border-gray-800">
                        <td className="py-2 pr-3 max-w-md break-words">
                          <div>{item.ips_signature || 'Signature not supplied'}</div>
                          {item.ips_signature_id && <div className="dash-note mt-0.5">ID {item.ips_signature_id}</div>}
                        </td>
                        <td data-label="Events" className="py-2 pr-3">{formatNumber(item.count)}</td>
                        <td data-label="Latest risk / severity" className="py-2 pr-3">
                          {item.ips_risk || 'Unknown'} / {item.ips_severity == null ? 'Unknown' : `${item.ips_severity}/10`}
                        </td>
                        <td data-label="Last seen" className="py-2 whitespace-nowrap">
                          {item.last_seen ? <time dateTime={item.last_seen}>{new Date(item.last_seen).toLocaleString()}</time> : 'Unknown'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          )}
        </>
      )}
    </section>
  )
})
