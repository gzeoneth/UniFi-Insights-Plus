// The receiver applies an inclusive upper bound with microsecond precision.
// Preserve the exact server cutoff for the partial first interval.
export function intervalScope(row, bucket, data) {
  const start = Date.parse(row.period)
  const cutoff = Date.parse(data.time_from)
  if (!Number.isFinite(start) || (data.time_from != null && !Number.isFinite(cutoff))) return null
  const time_from = cutoff >= start ? data.time_from : row.period
  const fixedMinutes = { '5m': 5, '15m': 15, hour: 60 }
  const end = fixedMinutes[bucket]
    ? start + fixedMinutes[bucket] * 60000
    : Date.parse(data.period_ends?.[row.period])
  if (!Number.isFinite(end) || end <= Date.parse(time_from)) return null
  return { time_from, time_to: new Date(end - 1).toISOString().replace('Z', '999Z') }
}

export function showLogs(scope) {
  window.dispatchEvent(new CustomEvent('drillToLogs', { detail: { log_type: null, ...scope } }))
}
