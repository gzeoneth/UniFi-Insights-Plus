import { memo, useState } from 'react'
import { showLogs } from '../lib/dashboardDrill'
import { ArrowUpRight } from 'lucide-react'
import { formatNumber, FlagIcon, countryName, decodeThreatCategories, formatServiceName, formatDateTime } from '../utils'
import { getThreatLevel } from '../lib/threatPresentation'
import NetworkBadge from './NetworkBadge'

function Address({ item, timeRange, action, destination }) {
  const open = () => window.dispatchEvent(new CustomEvent('drillToLogs', {
    detail: {
      [destination ? 'dst_ip' : 'src_ip']: item.ip,
      rule_action: action,
      time_range: timeRange,
    },
  }))
  const title = `View ${action === 'allow' ? 'allowed' : 'blocked'} logs for ${item.ip}`
  return <>
    <div className="flex items-center gap-1.5">
      {item.country && <FlagIcon code={item.country} />}
      <button type="button" onClick={open} aria-label={title} title={title} className="dash-ip">
        <span className="truncate" title={item.device_name || item.ip}>{item.device_name || item.ip}</span>
        <ArrowUpRight size={13} aria-hidden="true" className="shrink-0" />
      </button>
      <NetworkBadge vlan={item.vlan} size="sm" />
    </div>
    {item.device_name && <div className="dash-note truncate" title={item.ip}>{item.ip}</div>}
    {item.asn && <div className="dash-note truncate" title={item.asn}>{item.asn}</div>}
  </>
}

function Reputation({ item, timeRange }) {
  const details = [item.asn, item.city, item.rdns, decodeThreatCategories(item.threat_categories)].filter(Boolean).join(' · ')
  return <>
    <div className="flex items-center gap-1.5">
      <FlagIcon code={item.country} />
      <button type="button" className="dash-link truncate" title={item.ip} onClick={() => showLogs({
        time_range: timeRange, threat_min: 51, filter_rules: [{ field: 'remote_ip', operator: 'include', value: item.ip }],
      })}>{item.ip}</button>
      <span className={`font-medium ${getThreatLevel(item.threat_score)?.color || ''}`}>{item.threat_score}%</span>
    </div>
    {(details || item.last_seen) && (
      <div className="flex gap-1.5 dash-note">
        {item.last_seen && <time className="shrink-0" dateTime={item.last_seen} title={item.last_seen}>{formatDateTime(item.last_seen)}</time>}
        {details && <span className="truncate" title={details}>{details}</span>}
      </div>
    )}
  </>
}

function Country({ item, timeRange, action }) {
  const name = countryName(item.country)
  return <div className="flex gap-1.5 items-center" title={name}>
    <FlagIcon code={item.country} />
    <button className="dash-link truncate" onClick={() => showLogs({
      time_range: timeRange, country: item.country, rule_action: action,
      ...(action === 'allow' ? { direction: 'outbound' } : {}),
    })}>{name}</button>
  </div>
}

const CATEGORIES = [
  { key: 'top_active_internal_ips', title: 'Active internal IPs', action: 'allow' },
  { key: 'top_blocked_internal_ips', title: 'Blocked internal IPs', action: 'block' },
  { key: 'top_blocked_ips', title: 'Blocked external IPs', action: 'block' },
  { key: 'top_allowed_destinations', title: 'Allowed destinations', action: 'allow', destination: true },
  { key: 'top_threat_ips', title: 'IP reputation alerts', render: Reputation },
  { key: 'countries', title: 'Countries' },
  { key: 'top_dns', title: 'DNS queries', label: item => item.dns_query },
  { key: 'top_allowed_services', title: 'Allowed services', action: 'allow', label: item => formatServiceName(item.service_name) },
  { key: 'top_blocked_services', title: 'Blocked services', action: 'block', label: item => formatServiceName(item.service_name) },
]

function Ranking({ rows = [], limit, timeRange, category }) {
  if (!rows.length) return <p className="dash-empty">No events</p>
  const Label = category.render || Address
  return (
    <ol className="dash-list">
      {rows.slice(0, limit).map((item, index) => {
        const name = category.label?.(item)
        const service = category.label && category.action && item.service_name
        return (
          <li key={index}>
            <div className="min-w-0">
              {service && !service.includes(',') && !service.startsWith('!') ? (
                <button className="dash-link truncate max-w-full" title={name} onClick={() => showLogs({
                  time_range: timeRange, rule_action: category.action, service,
                })}>{name}</button>
              ) : category.label ? <div className="truncate" title={name}>{name || 'Unknown'}</div>
                : <Label item={item} timeRange={timeRange} action={category.action} destination={category.destination} />}
            </div>
            <span className="font-medium">{formatNumber(item.count)}</span>
          </li>
        )
      })}
    </ol>
  )
}

export default memo(function DashboardRankings({ data, timeRange }) {
  const [limit, setLimit] = useState(5)
  const max = Math.max(0, ...Object.values(data).filter(Array.isArray).map(list => list.length))
  return (
    <>
      <div className="flex items-center justify-between gap-2 mt-2">
        <h2 className="text-base font-semibold">Top activity</h2>
        {max > 5 && <div className="dash-ranges" role="group" aria-label="Rows per ranking">
          {[5, 10].map(value => (
            <button type="button" key={value} onClick={() => setLimit(value)}
              aria-pressed={limit === value}>Top {value}</button>
          ))}
        </div>}
      </div>
      {max === 0 ? <p className="dash-card dash-empty">No ranked activity in this range</p> : (
        <div className="dash-rankings">
          {CATEGORIES.map(category => (
            <section key={category.key} className="dash-card">
              <h3 className="dash-title mb-2">{category.title}</h3>
              {category.key === 'countries' ? (
                <div className="dash-pair dash-countries">
                  {['blocked', 'allowed'].map(action => (
                    <div className="min-w-0" key={action}>
                      <h4 className="dash-note">{action === 'allowed' ? 'Allowed outbound' : 'Blocked'}</h4>
                      <Ranking rows={data[`top_${action}_countries`]} limit={limit} timeRange={timeRange}
                        category={{ render: Country, action: action === 'allowed' ? 'allow' : 'block' }} />
                    </div>
                  ))}
                </div>
              ) : <Ranking rows={data[category.key]} limit={limit} timeRange={timeRange} category={category} />}
            </section>
          ))}
        </div>
      )}
    </>
  )
})
