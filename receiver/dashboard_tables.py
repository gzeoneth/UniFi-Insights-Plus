"""Exact top-N rankings over either a full scan or a verified interior and its edges."""

from dataclasses import dataclass
import json

from dashboard_queries import dashboard_relation
from query_helpers import device_name_client_lateral, device_name_coalesce


# Bound history before serialization. High-cardinality profiles use the direct
# query on subsequent reads instead of repeatedly transferring large groups.
_MAX_GROUPS = 150_000
_MAX_GROUP_BYTES = 12 * 1024 * 1024
_MAX_PAYLOAD_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class _Ranking:
    part: str
    groups: str
    rank: str
    keys: tuple[tuple[str, str], ...]
    counts: tuple[str, ...]
    maxima: tuple[tuple[str, str], ...] = ()

    def _scan(self, where, source):
        return self.groups.format(source=dashboard_relation(source), where=where)

    def direct(self, where, source):
        return f'WITH grouped AS ({self._scan(where, source)}) {self.rank}'

    def _merge(self, edges):
        # Preserve all keys. The eleventh group in each half may rank first
        # after combining their counts. Metadata maxima are independent.
        keys = ', '.join(name for name, _ in self.keys)
        measures = [f'SUM({name})::bigint AS {name}' for name in self.counts]
        measures.extend(f'MAX({name}) AS {name}' for name, _ in self.maxima)
        return f"""
            SELECT {keys}, {', '.join(measures)}
            FROM (SELECT * FROM history UNION ALL {edges}) parts
            GROUP BY {keys}
        """

    def execute(self, cur, scope, source, extra, window):
        """Return only ranked results; inventory and WAN filters are always fresh."""
        payload = window.lookup(self.part) if window else False
        if payload is False:
            where, params = scope
            cur.execute(self.direct(where, source), [*params, *extra])
            return cur.fetchall()

        edge_where, edge_params = window.edges
        merged = self._merge(self._scan(edge_where, source))
        # Store parallel PostgreSQL arrays as text. Native array I/O keeps
        # address masks, byte-exact labels, NULLs and array-valued metadata.
        # JSON is only an envelope for the small fixed number of columns.
        fields = self.keys + tuple((name, 'bigint') for name in self.counts) + self.maxima
        if payload is not None:
            names = ', '.join(name for name, _ in fields)
            types = ', '.join(f'%s::{kind.removesuffix("[]")}[]' for _, kind in fields)
            columns = ', '.join(f'{name}::{kind}' for name, kind in fields)
            cur.execute(f"""
                WITH history AS (
                    SELECT {columns} FROM unnest({types}) AS h({names})
                ), grouped AS ({merged}) {self.rank}
            """, [*json.loads(payload), *edge_params, *extra])
            return cur.fetchall()

        # Arrays of different dimensions cannot be combined with array_agg.
        # Serialize each array-valued maximum as a single text element first.
        values = [name + '::text' if kind.endswith('[]') else name for name, kind in fields]
        arrays = ', '.join(f'array_agg({value})::text' for value in values)
        where, params = window.interior
        # Share the interior scan with the first response. The single cache
        # row also handles an empty ranking. No base rows leave PostgreSQL.
        cur.execute(f"""
            WITH history AS MATERIALIZED ({self._scan(where, source)}),
            grouped AS ({merged}),
            ranked AS (SELECT row_number() OVER () AS ordinal, r.*
                       FROM ({self.rank}) r),
            saved AS (
                SELECT 1 AS ordinal,
                       CASE WHEN count(*) <= %s AND COALESCE(sum(pg_column_size(h)), 0) <= %s
                            THEN (SELECT json_build_array({arrays})::text FROM history)
                       END AS payload
                FROM (SELECT * FROM history LIMIT %s) h
            )
            SELECT ranked.*,
                   CASE WHEN octet_length(saved.payload) <= %s THEN saved.payload END AS payload
            FROM ranked FULL JOIN saved USING (ordinal)
            ORDER BY COALESCE(ranked.ordinal, saved.ordinal)
        """, [*params, *edge_params, *extra, _MAX_GROUPS, _MAX_GROUP_BYTES,
              _MAX_GROUPS + 1, _MAX_PAYLOAD_BYTES])
        rows = cur.fetchall()
        payload = rows[0]['payload']
        window.remember(self.part, payload.encode() if payload else False)
        if rows[0]['ordinal'] is None:
            return []
        for row in rows:
            del row['ordinal'], row['payload']
        return rows


def _dimension_rank():
    branches = []
    for category, column, count_column in (
        ('top_blocked_countries', 'geo_country', 'blocked'),
        ('top_allowed_countries', 'geo_country', 'allowed_outbound'),
        ('top_blocked_services', 'service_name', 'blocked'),
        ('top_allowed_services', 'service_name', 'allowed'),
        ('top_dns', 'dns_query', 'dns'),
    ):
        branches.append(f"""(
            SELECT '{category}'::text AS category, {column} AS label,
                   {count_column} AS count
            FROM grouped
            WHERE {column} IS NOT NULL AND {count_column}>0
            ORDER BY count DESC, label LIMIT 10
        )""")
    return f"SELECT * FROM ({' UNION ALL '.join(branches)}) ranked ORDER BY category, count DESC, label"


# Each individual grouping set supplies a single non-NULL key. Null-only
# groups cannot appear in any list and need no separate grouping flag.
DIMENSIONS = _Ranking(
    'dimensions',
    """
        SELECT geo_country, service_name, dns_query,
               COUNT(*) FILTER(WHERE rule_action='block') AS blocked,
               COUNT(*) FILTER(WHERE rule_action='allow') AS allowed,
               COUNT(*) FILTER(WHERE rule_action='allow' AND direction='outbound') AS allowed_outbound,
               COUNT(*) FILTER(WHERE log_type='dns') AS dns
        FROM {source} WHERE {where}
          AND ((rule_action='block' AND (geo_country IS NOT NULL OR service_name IS NOT NULL))
            OR (rule_action='allow' AND (service_name IS NOT NULL
                OR (direction='outbound' AND geo_country IS NOT NULL)))
            OR (log_type='dns' AND dns_query IS NOT NULL))
        GROUP BY GROUPING SETS ((geo_country), (service_name), (dns_query))
        HAVING geo_country IS NOT NULL OR service_name IS NOT NULL OR dns_query IS NOT NULL
    """,
    _dimension_rank(),
    keys=(('geo_country', 'text'), ('service_name', 'text'), ('dns_query', 'text')),
    counts=('blocked', 'allowed', 'allowed_outbound', 'dns'),
)


def dimension_tables_sql(where, *, source='logs'):
    return DIMENSIONS.direct(where, source)


# Retain blocked metadata on source groups and allowed metadata on
# destinations. No other combination is consumed by the four rankings.
ADDRESSES = _Ranking(
    'addresses',
    """
        SELECT src_ip, dst_ip,
               COUNT(*) FILTER(WHERE rule_action='block') AS blocked,
               COUNT(*) FILTER(WHERE rule_action='allow') AS allowed,
               CASE WHEN src_ip IS NOT NULL THEN MAX(geo_country) FILTER(WHERE rule_action='block') END AS blocked_country,
               CASE WHEN src_ip IS NOT NULL THEN MAX(asn_name) FILTER(WHERE rule_action='block') END AS blocked_asn,
               CASE WHEN src_ip IS NOT NULL THEN MAX(threat_score) FILTER(WHERE rule_action='block') END AS blocked_score,
               CASE WHEN dst_ip IS NOT NULL THEN MAX(geo_country) FILTER(WHERE rule_action='allow') END AS allowed_country,
               CASE WHEN dst_ip IS NOT NULL THEN MAX(asn_name) FILTER(WHERE rule_action='allow') END AS allowed_asn
        FROM {source} WHERE {where}
          AND rule_action IN ('block','allow')
          AND (src_ip IS NOT NULL OR dst_ip IS NOT NULL)
        GROUP BY GROUPING SETS ((src_ip), (dst_ip))
        HAVING src_ip IS NOT NULL OR (dst_ip IS NOT NULL AND COUNT(*) FILTER(WHERE rule_action='allow')>0)
    """,
    f"""
    SELECT t.category,host(t.address) AS ip,t.count,t.country,t.asn,t.threat_score,
           {device_name_coalesce('c')}
    FROM (
        (SELECT 'top_blocked_ips'::text AS category, src_ip AS address, blocked AS count,
                blocked_country AS country, blocked_asn AS asn, blocked_score AS threat_score
         FROM grouped WHERE src_ip IS NOT NULL AND blocked>0
           AND host(src_ip)!=ALL(%s) AND is_public_inet(src_ip)
         ORDER BY count DESC, address LIMIT 10)
        UNION ALL
        (SELECT 'top_blocked_internal_ips',src_ip,blocked,NULL::text,NULL::text,NULL::integer
         FROM grouped WHERE src_ip IS NOT NULL AND blocked>0
           AND NOT is_public_inet(src_ip)
         ORDER BY blocked DESC,src_ip LIMIT 10)
        UNION ALL
        (SELECT 'top_active_internal_ips',src_ip,allowed,NULL::text,NULL::text,NULL::integer
         FROM grouped WHERE src_ip IS NOT NULL AND allowed>0
           AND NOT is_public_inet(src_ip) AND host(src_ip)!=ALL(%s)
         ORDER BY allowed DESC,src_ip LIMIT 10)
        UNION ALL
        (SELECT 'top_allowed_destinations',dst_ip,allowed,allowed_country,allowed_asn,NULL::integer
         FROM grouped WHERE dst_ip IS NOT NULL AND allowed>0
           AND host(dst_ip)!=ALL(%s) AND is_public_inet(dst_ip)
         ORDER BY allowed DESC,dst_ip LIMIT 10)
    ) t
    {device_name_client_lateral("CASE WHEN t.category IN ('top_blocked_internal_ips', 'top_active_internal_ips') THEN t.address END", 'c', recency_expr='%s')}
    ORDER BY t.category,t.count DESC,t.address
    """,
    keys=(('src_ip', 'inet'), ('dst_ip', 'inet')),
    counts=('blocked', 'allowed'),
    maxima=(('blocked_country', 'text'), ('blocked_asn', 'text'), ('blocked_score', 'integer'),
            ('allowed_country', 'text'), ('allowed_asn', 'text')),
)


def address_tables_sql(where, *, source='logs'):
    return ADDRESSES.direct(where, source)


THREATS = _Ranking(
    'threats',
    """
        SELECT remote_ip, COUNT(*) AS count, MAX(geo_country) AS country,
               MAX(asn_name) AS asn, MAX(geo_city) AS city, MAX(rdns) AS rdns,
               MAX(threat_score) AS threat_score, MAX(threat_categories) AS threat_categories,
               MAX(timestamp) AS last_seen
        FROM {source} WHERE {where} AND threat_score>50 AND remote_ip IS NOT NULL
        GROUP BY remote_ip
    """,
    """
    SELECT host(s.remote_ip) AS ip,s.count,s.country,s.asn,s.city,s.rdns,
           s.threat_score,COALESCE(s.threat_categories,t.threat_categories) AS threat_categories,
           s.last_seen
    FROM (
        SELECT * FROM grouped WHERE host(remote_ip)!=ALL(%s)
        ORDER BY threat_score DESC,count DESC,remote_ip LIMIT 10
    ) s LEFT JOIN ip_threats t ON s.remote_ip=t.ip
    ORDER BY s.threat_score DESC,s.count DESC,s.remote_ip
    """,
    keys=(('remote_ip', 'inet'),),
    counts=('count',),
    maxima=(('country', 'text'), ('asn', 'text'), ('city', 'text'), ('rdns', 'text'),
            ('threat_score', 'integer'), ('threat_categories', 'text[]'), ('last_seen', 'timestamptz')),
)
