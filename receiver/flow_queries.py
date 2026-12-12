"""Choose an exact source for each Flow aggregate and group native keys."""

from aggregate_source import choose_aggregate_source
from dashboard_queries import dashboard_relation
from dashboard_source import PROJECTED_SECURITY
from query_helpers import build_log_query, parse_time_range


class FlowScope:
    """Validate before pool checkout and freeze one cutoff for both paths."""

    def __init__(self, *, log_type, time_range, time_from, time_to, rule_action,
                 direction, filter_rules, exclude_groups, interface=None, service=None,
                 dst_port=None, protocol=None):
        self.cutoff = time_from or parse_time_range(time_range)
        self.filters = dict(
            log_type=log_type, time_range=None, time_from=self.cutoff, time_to=time_to,
            src_ip=None, dst_ip=None, ip=None, direction=direction,
            rule_action=rule_action, rule_name=None, country=None, threat_min=None,
            search=None, service=service, interface=interface,
            dst_port=dst_port, protocol=protocol,
            filter_rules=filter_rules, exclude_groups=exclude_groups,
        )
        self.raw = build_log_query(**self.filters)

    def resolve(self, cur, *, prefer_raw=False):
        """Choose the relation before any other read in this transaction."""
        rules = self.filters['filter_rules']
        if prefer_raw or self.filters['dst_port'] or self.filters['service']:
            return 'logs', *self.raw
        source = choose_aggregate_source(cur, self.cutoff, rules, self.filters['exclude_groups'])
        if source == 'logs':
            return source, *self.raw
        return source, *build_log_query(**self.filters, security_predicates=PROJECTED_SECURITY)


# (group key, display expression). Compute host text and port labels once per
# group. set_masklen preserves distinct hosts but ignores INET masks as host()
# does; the original string dimensions retain their NULL/label collisions.
_DIMENSIONS = {
    'src_ip': ('set_masklen(src_ip, -1)', 'host({})'),
    'dst_ip': ('set_masklen(dst_ip, -1)', 'host({})'),
    'dst_port': ('dst_port', "COALESCE({}::text, 'Unknown')"),
    'protocol': ("COALESCE(LOWER(protocol), 'unknown')", '{}'),
    'service_name': ("COALESCE(service_name, 'Unknown')", '{}'),
    'direction': ("COALESCE(direction, 'unknown')", '{}'),
    'interface_in': ("COALESCE(interface_in, 'unknown')", '{}'),
    'interface_out': ("COALESCE(interface_out, 'unknown')", '{}'),
}


def graph_query(dims, where, *, source='logs'):
    keys, columns = [], []
    for dimension, alias in zip(dims, ('a', 'b', 'c'), strict=True):
        key, display = _DIMENSIONS[dimension]
        columns.append(f'({display.format(alias)})::text AS {alias}')
        keys.append(f'{key} AS {alias}')
    # An explicit boundary keeps the original IPs out of the aggregate's
    # working set. Only the three normalized group keys enter the sort/hash.
    return f"""
        SELECT {', '.join(columns)}, value
        FROM (
            SELECT {', '.join(keys)}, COUNT(*) AS value
            FROM {dashboard_relation(source)}
            WHERE {where} AND src_ip IS NOT NULL AND dst_ip IS NOT NULL
            GROUP BY 1, 2, 3
        ) grouped
    """


def host_peers_query(where):
    """Share one indexed raw scan between the summary and both peer lists.

    The filter fixes at least one endpoint, so a pair group already has the
    exact per-peer counts and maxima. Keep the original INET grouping for
    lists and use host addresses for the cross-direction distinct count.
    """
    def top_peers(side, other):
        return f"""(
            SELECT json_agg(p) FROM (
                SELECT host({other}) AS peer_ip, total_events AS count,
                       allow_count, block_count, asn_name, rdns
                FROM peers WHERE {side} = %s::inet AND {other} IS NOT NULL
                ORDER BY total_events DESC, {other} LIMIT 10
            ) p
        )"""

    return f"""
        WITH peers AS MATERIALIZED (
            SELECT src_ip, dst_ip, COUNT(*) AS total_events,
                   COUNT(*) FILTER (WHERE rule_action='allow') AS allow_count,
                   COUNT(*) FILTER (WHERE rule_action='block') AS block_count,
                   MIN(timestamp) AS first_seen, MAX(timestamp) AS last_seen,
                   MAX(asn_name) AS asn_name, MAX(rdns) AS rdns
            FROM logs WHERE {where}
            GROUP BY src_ip, dst_ip
        )
        SELECT COALESCE(SUM(total_events), 0)::bigint AS total_events,
               COALESCE(SUM(allow_count), 0)::bigint AS allow_count,
               COALESCE(SUM(block_count), 0)::bigint AS block_count,
               COUNT(DISTINCT CASE WHEN src_ip = %s::inet THEN host(dst_ip)
                                   ELSE host(src_ip) END) AS unique_peers,
               MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen,
               MAX(asn_name) AS asn_name, MAX(rdns) AS rdns,
               {top_peers('src_ip', 'dst_ip')} AS peers_out,
               {top_peers('dst_ip', 'src_ip')} AS peers_in
        FROM peers
    """
