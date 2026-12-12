"""Use one set of small partial counts for both Overview and Charts."""

from datetime import datetime
import json

from dashboard_queries import dashboard_relation, overview_result, period_expression, series_result
from dashboard_windows import window_for
from request_work import phase


# Bound the product of time buckets, directions, actions and event types.
_MAX_GROUPS = 8192


def _groups(cur, bucket, visibility, time_scope, *, source, utc):
    # The time condition belongs in WHERE. Visibility belongs in GROUP BY:
    # excluded events still contribute to the total before exclusions.
    bounds, times = time_scope
    predicate, extra = visibility
    # Group the small action domain first. This replaces five per-event
    # filters with comparisons on the aggregated rows and lets PostgreSQL
    # use partial hash aggregation without a large sort on common plans.
    cur.execute(f"""
        WITH counts AS MATERIALIZED (
            SELECT ({predicate}) IS TRUE AS visible,
                   {period_expression(bucket, utc=utc)} AS period, log_type, direction, rule_action,
                   COUNT(*) AS total, COUNT(*) FILTER (WHERE threat_score>50) AS threats
            FROM {dashboard_relation(source)} WHERE {bounds}
            GROUP BY visible, period, log_type, direction, rule_action
        )
        SELECT visible, period, log_type, direction, total, threats,
               CASE WHEN rule_action='block' THEN total ELSE 0 END AS blocked,
               CASE WHEN log_type='firewall' AND rule_action IS NOT NULL
                    THEN total ELSE 0 END AS action_events,
               CASE WHEN log_type='firewall' AND rule_action='allow'
                    THEN total ELSE 0 END AS allowed,
               CASE WHEN log_type='firewall' AND rule_action='block'
                    THEN total ELSE 0 END AS block,
               CASE WHEN log_type='firewall' AND rule_action='redirect'
                    THEN total ELSE 0 END AS redirect
        FROM counts
        LIMIT %s
    """, [*extra, *times, _MAX_GROUPS + 1])
    return cur.fetchall()


def _summary(rows):
    periods = {}
    for row in rows:
        if not row['visible']:
            continue
        period = row['period']
        if isinstance(period, str):
            period = datetime.fromisoformat(period)
        counts = periods.setdefault(period, dict(period=period, total=0, action_events=0,
                                                 allow=0, block=0, redirect=0))
        counts['allow'] += row['allowed']
        for field in ('total', 'action_events', 'block', 'redirect'):
            counts[field] += row[field]
    return overview_result(rows), series_result(periods[t] for t in sorted(periods))


def raw_summary(cur, cutoff, bucket, scope):
    """Evaluate raw exclusions once for a paired request. Never cache raw counts."""
    time_scope = ('timestamp >= %s', [cutoff])
    visibility = ('TRUE', []) if scope == time_scope else scope
    utc = cur.connection.get_parameter_status('TimeZone') in ('UTC', 'Etc/UTC', 'GMT')
    with phase('query'), phase('stats_overview'):
        rows = _groups(cur, bucket, visibility, time_scope, source='logs', utc=utc)
    # If dimensions are unexpectedly diverse, use the separate exact
    # aggregates in the very same snapshot. Never return a truncated chart.
    return _summary(rows) if len(rows) <= _MAX_GROUPS else None


def incremental_summary(cur, cutoff, bucket, scope, source, *, stage='stats_overview'):
    window = window_for(cur, cutoff, scope, source=source)
    if window is None:
        return None
    key = 'summary:' + bucket
    payload = window.lookup(key)
    if payload is False:
        return None
    with phase('query'), phase(stage):
        if payload is None:
            rows = _groups(cur, bucket, window.visibility, window.bounds(False), source=source, utc=window.utc)
            if len(rows) > _MAX_GROUPS:
                window.remember(key, False)
                return None
            window.remember(key, json.dumps(rows, default=datetime.isoformat).encode())
        else:
            rows = json.loads(payload)
        edges = _groups(cur, bucket, window.visibility, window.bounds(True), source=source, utc=window.utc)
        if len(edges) > _MAX_GROUPS:
            window.remember(key, False)
            return None
        rows.extend(edges)
    return _summary(rows)
