"""Flow graph, zone matrix, and host detail endpoints."""

import ipaddress
import logging
from collections import defaultdict
from datetime import datetime
from heapq import nlargest
from typing import Optional

from fastapi import APIRouter, Query, HTTPException

from psycopg2.extras import RealDictCursor

from db import get_config
from dashboard_queries import zone_query
from flow_queries import FlowScope, graph_query, host_peers_query
from request_work import phase
from deps import get_conn, put_conn, enricher_db
from ip_identity import load_identity_config, annotate_ip
from query_helpers import (build_log_query, validate_time_params, ALLOWED_DIMENSIONS,
                          device_name_client_lateral, device_name_device_lateral,
                          device_name_coalesce, CLIENT_NAME_ORDER, DEVICE_NAME_ORDER)

logger = logging.getLogger('api.flows')

router = APIRouter()

MAX_NODES = 200
MAX_LINKS = 400
MIN_TOP_N = 3


def _rank_dimensions(grouped_rows, top_n):
    """Rank each dimension once. Ties retain the database's first-seen order."""
    totals_a = defaultdict(int)
    totals_b = defaultdict(int)
    totals_c = defaultdict(int)
    for row in grouped_rows:
        totals_a[row[0]] += row[3]
        totals_b[row[1]] += row[3]
        totals_c[row[2]] += row[3]

    return [nlargest(top_n, totals, key=totals.get)
            for totals in (totals_a, totals_b, totals_c)]


def _remap_top_n(grouped_rows, rankings, top_n):
    """Fold non-top values into Other while preserving first-seen order."""
    top_a, top_b, top_c = (set(values[:top_n]) for values in rankings)
    final = defaultdict(int)
    for row in grouped_rows:
        a = row[0] if row[0] in top_a else 'Other'
        b = row[1] if row[1] in top_b else 'Other'
        c = row[2] if row[2] in top_c else 'Other'
        final[(a, b, c)] += row[3]

    return [(a, b, c, cnt) for (a, b, c), cnt in final.items()]


def _bounded_sankey(cursor, dims, requested):
    """Find the highest top-N within the display caps.

    Every smaller ranking is a prefix of the original. Dropping a value only
    merges nodes and links, so a failed size bounds all larger sizes as well.
    Only two passes touch all SQL groups. Retries handle at most (N+1)^3
    tuples, without sorting or recomputing ranks across the original history.
    """
    # An unnamed psycopg2 cursor already holds the result in libpq. Rewind
    # that local result instead of retaining a second copy as Python tuples.
    rankings = _rank_dimensions(cursor, requested)
    if not rankings[0]:
        return [], [], requested
    cursor.scroll(0, mode='absolute')
    compact = _remap_top_n(cursor, rankings, requested)
    lower, upper = MIN_TOP_N, requested
    size = requested
    best = None
    while lower <= upper:
        rows = compact if size == requested else _remap_top_n(compact, rankings, size)
        # Sort only the presentation copy. Retrying from frequency order
        # would change the order of links tied after further merges.
        nodes, links = _build_sankey(sorted(rows, key=lambda row: -row[3]), dims)
        if len(nodes) <= MAX_NODES and len(links) <= MAX_LINKS:
            best = nodes, links, size
            lower = size + 1
        else:
            upper = size - 1
        size = (lower + upper) // 2
    if best is None:
        raise HTTPException(
            status_code=400,
            detail=f"Flow graph too dense even at top_n={MIN_TOP_N}. "
                   "Try narrowing filters or changing dimensions."
        )
    return best


def _build_sankey(rows, dims):
    """Convert remapped (a, b, c, count) tuples into nodes + links for Sankey."""
    node_values = {}  # id -> total value
    link_map = {}     # (source_id, target_id) -> value

    dim_a, dim_b, dim_c = dims

    for row in rows:
        a_val, b_val, c_val, value = row
        a_id = f"{dim_a}:{a_val}"
        b_id = f"{dim_b}:{b_val}"
        c_id = f"{dim_c}:{c_val}"

        # Accumulate node values
        node_values[a_id] = node_values.get(a_id, 0) + value
        node_values[b_id] = node_values.get(b_id, 0) + value
        node_values[c_id] = node_values.get(c_id, 0) + value

        # Accumulate link values (a→b and b→c)
        ab = (a_id, b_id)
        link_map[ab] = link_map.get(ab, 0) + value
        bc = (b_id, c_id)
        link_map[bc] = link_map.get(bc, 0) + value

    nodes = [
        {"id": nid, "label": nid.split(":", 1)[1], "type": nid.split(":", 1)[0], "value": val}
        for nid, val in node_values.items()
    ]
    links = [
        {"source": src, "target": tgt, "value": val}
        for (src, tgt), val in link_map.items()
    ]

    return nodes, links


def _lookup_ip_info(conn, nodes):
    """Bulk lookup device names, VLAN, and network badges for IP nodes."""
    ip_set = {n['label'] for n in nodes
              if n['type'] in ('src_ip', 'dst_ip') and n['label'] != 'Other'}
    if not ip_set:
        return {}, {}, {}

    device_names = {}
    ip_list = list(ip_set)
    placeholders = ','.join(['%s::inet'] * len(ip_list))

    # Track VLAN per IP from unifi_clients
    client_vlans = {}

    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(f"""
            SELECT DISTINCT ON (ip) host(ip) AS ip_str,
                   COALESCE(device_name, hostname, oui) AS device_name,
                   vlan
            FROM unifi_clients
            WHERE ip IN ({placeholders})
            ORDER BY ip, {CLIENT_NAME_ORDER}, mac
        """, ip_list)
        for row in cur.fetchall():
            if row['device_name']:
                device_names[row['ip_str']] = row['device_name']
            if row['vlan'] is not None:
                client_vlans[row['ip_str']] = row['vlan']

        missing = [i for i in ip_list if i not in device_names]
        if missing:
            ph = ','.join(['%s::inet'] * len(missing))
            cur.execute(f"""
                SELECT DISTINCT ON (ip) host(ip) AS ip_str,
                       COALESCE(device_name, model) AS device_name
                FROM unifi_devices
                WHERE ip IN ({ph})
                ORDER BY ip, {DEVICE_NAME_ORDER}, mac
            """, missing)
            for row in cur.fetchall():
                if row['device_name']:
                    device_names[row['ip_str']] = row['device_name']

    # Annotate from identity config (gateway, WAN, VPN)
    gateway_vlans = {}
    vpn_badges = {}
    cfg = load_identity_config(enricher_db)
    for ip_str in ip_set:
        name, vlan, vpn_badge = annotate_ip(cfg, ip_str, device_names.get(ip_str))
        if name:
            device_names[ip_str] = name
        if vlan is not None:
            gateway_vlans[ip_str] = vlan
        elif ip_str in client_vlans:
            gateway_vlans[ip_str] = client_vlans[ip_str]
        if vpn_badge:
            vpn_badges[ip_str] = vpn_badge

    return device_names, gateway_vlans, vpn_badges


@router.get("/api/flows/graph")
def get_flow_graph(
    time_range: Optional[str] = Query("24h"),
    time_from: Optional[str] = Query(None),
    time_to: Optional[str] = Query(None),
    dimensions: str = Query("src_ip,dst_port,dst_ip"),
    top_n: int = Query(15, ge=3, le=50),
    log_type: Optional[str] = Query("firewall"),
    rule_action: Optional[str] = Query(None),
    direction: Optional[str] = Query(None),
    interface: Optional[str] = Query(None),
    ip: Optional[str] = Query(None),
    filter_rules: Optional[str] = None,
    exclude_groups: Optional[str] = None,
):
    # Validate dimensions
    dims = [d.strip() for d in dimensions.split(',')]
    if len(dims) != 3 or len(set(dims)) != 3:
        raise HTTPException(status_code=400, detail="dimensions must be exactly 3 unique values")
    for d in dims:
        if d not in ALLOWED_DIMENSIONS:
            raise HTTPException(status_code=400, detail=f"Invalid dimension: {d}. Allowed: {sorted(ALLOWED_DIMENSIONS)}")

    # Validate IP filter
    ip_filter = ""
    ip_params_extra = []
    if ip:
        try:
            ipaddress.ip_address(ip)
        except ValueError as err:
            raise HTTPException(status_code=400, detail="Invalid IP address") from err
        ip_filter = " AND (src_ip = %s::inet OR dst_ip = %s::inet)"
        ip_params_extra = [ip, ip]

    time_range, time_from, time_to = validate_time_params(time_range, time_from, time_to)

    scope = FlowScope(
        log_type=log_type, time_range=time_range, time_from=time_from, time_to=time_to,
        direction=direction, rule_action=rule_action, interface=interface,
        filter_rules=filter_rules, exclude_groups=exclude_groups,
    )
    requested_top_n = top_n
    # An unfiltered firewall graph can use idx_logs_flow_agg without
    # visiting the raw heap. Prefer that path over reading the projection.
    covered_by_index = (
        log_type == 'firewall' and not (direction or rule_action or interface
                                        or filter_rules or exclude_groups)
        and set(dims) <= {'src_ip', 'dst_ip', 'dst_port', 'protocol'}
    )

    conn = get_conn()
    try:
        with conn.cursor() as cur:
            source, where, params = scope.resolve(cur, prefer_raw=bool(ip) or covered_by_index)
            with phase('query'):
                cur.execute(graph_query(dims, where + ip_filter, source=source),
                            params + ip_params_extra)
            nodes, links, top_n = _bounded_sankey(cur, dims, requested_top_n)
        device_names, gateway_vlans, vpn_badges = _lookup_ip_info(conn, nodes)
        with phase('commit'):
            conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        logger.exception("Error fetching flow graph")
        raise HTTPException(status_code=500, detail="Internal server error") from e
    finally:
        put_conn(conn)

    return {
        "nodes": nodes,
        "links": links,
        "device_names": device_names,
        "gateway_vlans": gateway_vlans,
        "vpn_badges": vpn_badges,
        "interface_labels": get_config(enricher_db, 'interface_labels', {}) or {},
        "wan_interfaces": list(get_config(enricher_db, 'wan_interfaces', []) or []),
        "meta": {
            "requested_top_n": requested_top_n,
            "applied_top_n": top_n,
            "capped": top_n != requested_top_n,
        }
    }


@router.get("/api/flows/zone-matrix")
def get_zone_matrix(
    time_range: Optional[str] = Query("24h"),
    time_from: Optional[str] = Query(None),
    time_to: Optional[str] = Query(None),
    log_type: Optional[str] = Query("firewall"),
    rule_action: Optional[str] = Query(None),
    direction: Optional[str] = Query(None),
    filter_rules: Optional[str] = None,
    exclude_groups: Optional[str] = None,
):
    time_range, time_from, time_to = validate_time_params(time_range, time_from, time_to)

    scope = FlowScope(
        log_type=log_type, time_range=time_range, time_from=time_from, time_to=time_to,
        direction=direction, rule_action=rule_action,
        filter_rules=filter_rules, exclude_groups=exclude_groups,
    )
    labels = get_config(enricher_db, 'interface_labels', {}) or {}

    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            source, where, params = scope.resolve(cur)
            with phase('query'):
                cur.execute(zone_query(where, source=source), params)
                rows = cur.fetchall()
        with phase('commit'):
            conn.commit()

        interfaces = sorted({r['interface_in'] for r in rows} | {r['interface_out'] for r in rows})
        cells = [
            {
                "interface_in": r['interface_in'],
                "interface_out": r['interface_out'],
                "in_label": labels.get(r['interface_in'], r['interface_in']),
                "out_label": labels.get(r['interface_out'], r['interface_out']),
                "total": r['total'],
                "allow_count": r['allow_count'],
                "block_count": r['block_count'],
                "unique_pairs": r['unique_pairs'],
            }
            for r in rows
        ]

        return {
            "cells": cells,
            "interfaces": interfaces,
            "labels": {iface: labels.get(iface, iface) for iface in interfaces},
        }
    except Exception as e:
        conn.rollback()
        logger.exception("Error fetching zone matrix")
        raise HTTPException(status_code=500, detail="Internal server error") from e
    finally:
        put_conn(conn)


@router.get("/api/flows/host-detail")
def get_host_detail(
    ip: str = Query(...),
    time_range: Optional[str] = Query("24h"),
    time_from: Optional[str] = Query(None),
    time_to: Optional[str] = Query(None),
    log_type: Optional[str] = Query("firewall"),
    rule_action: Optional[str] = Query(None),
    direction: Optional[str] = Query(None),
    filter_rules: Optional[str] = None,
    exclude_groups: Optional[str] = None,
):
    # Validate IP
    try:
        ipaddress.ip_address(ip)
    except ValueError as err:
        raise HTTPException(status_code=400, detail="Invalid IP address") from err

    time_range, time_from, time_to = validate_time_params(time_range, time_from, time_to)

    where, params = build_log_query(
        log_type=log_type, time_range=time_range, time_from=time_from, time_to=time_to,
        src_ip=None, dst_ip=None, ip=None, direction=direction,
        rule_action=rule_action, rule_name=None, country=None, threat_min=None,
        search=None, service=None, interface=None,
        filter_rules=filter_rules, exclude_groups=exclude_groups,
    )

    # All host queries use parenthesized OR to prevent precedence bugs with base filters
    host_where = f"{where} AND (src_ip = %s::inet OR dst_ip = %s::inet)"
    host_params = params + [ip, ip]

    conn = get_conn()
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # The summary, both peer lists and the independent port scan
            # must describe one snapshot even while ingestion continues.
            cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
            with phase('query'):
                cur.execute(host_peers_query(host_where), host_params + [ip, ip, ip])
                summary = dict(cur.fetchone())
            peers_out_raw = summary.pop('peers_out') or []
            peers_in_raw = summary.pop('peers_in') or []
            # Convert timestamps to ISO strings
            for k in ('first_seen', 'last_seen'):
                if summary[k]:
                    summary[k] = summary[k].isoformat()

            # Device info
            cur.execute(f"""
                SELECT COALESCE(device_name, hostname, oui) AS device_name,
                       network, vlan, mac
                FROM unifi_clients WHERE ip = %s::inet
                ORDER BY {CLIENT_NAME_ORDER}, mac LIMIT 1
            """, [ip])
            device = cur.fetchone()
            if not device:
                cur.execute(f"""
                    SELECT COALESCE(device_name, model) AS device_name,
                           NULL AS network, NULL AS vlan, mac
                    FROM unifi_devices WHERE ip = %s::inet
                    ORDER BY {DEVICE_NAME_ORDER}, mac LIMIT 1
                """, [ip])
                device = cur.fetchone()
            device = dict(device) if device else {"device_name": None, "network": None, "vlan": None, "mac": None}

            # Identity annotation (gateway/WAN/VPN) — identity vlan takes precedence; DB network preserved if set
            cfg = load_identity_config(enricher_db)
            name, vlan, vpn_badge = annotate_ip(cfg, ip, device.get('device_name'))
            if name:
                device['device_name'] = name
            if vlan is not None:
                device['vlan'] = vlan
            if vpn_badge and not device.get('network'):
                device['network'] = vpn_badge

            # Enrich header with ASN/rDNS from summary query (useful for external IPs with no device entry)
            device['asn_name'] = summary.pop('asn_name', None)
            device['rdns'] = summary.pop('rdns', None)

            # Bulk-enrich peer device names (single query for all peers)
            all_peer_ips = list({p['peer_ip'] for p in peers_out_raw + peers_in_raw})
            peer_name_map = {}
            if all_peer_ips:
                cur.execute(f"""
                    SELECT host(p.ip) AS peer_ip,
                           {device_name_coalesce('c', 'd')}
                    FROM unnest(%s::inet[]) AS p(ip)
                    {device_name_client_lateral('p.ip', 'c')}
                    {device_name_device_lateral('p.ip', 'd')}
                """, [all_peer_ips])
                peer_name_map = {r['peer_ip']: r['device_name'] for r in cur.fetchall()}
            for peer in peers_out_raw + peers_in_raw:
                peer['device_name'] = peer_name_map.get(peer['peer_ip'])

            # Keep port aggregation independent to permit parallel partial
            # aggregation in both scans for hosts with large histories.
            with phase('query'):
                cur.execute(f"""
                    SELECT dst_port, COALESCE(service_name, 'Unknown') AS service_name,
                           COALESCE(LOWER(protocol), 'unknown') AS protocol,
                           COUNT(*) AS count
                    FROM logs
                    WHERE {host_where} AND dst_port IS NOT NULL
                    GROUP BY dst_port, service_name, protocol
                    ORDER BY count DESC
                    LIMIT 15
                """, host_params)
                ports = [dict(r) for r in cur.fetchall()]

        with phase('commit'):
            conn.commit()

        return {
            "ip": ip,
            "device_name": device.get("device_name"),
            "network": device.get("network"),
            "vlan": device.get("vlan"),
            "mac": device.get("mac"),
            "asn_name": device.get("asn_name"),
            "rdns": device.get("rdns"),
            "summary": summary,
            "peers_as_source": peers_out_raw,
            "peers_as_destination": peers_in_raw,
            "ports": ports,
        }
    except HTTPException:
        conn.rollback()
        raise
    except Exception as e:
        conn.rollback()
        logger.exception("Error fetching host detail for %s", ip)
        raise HTTPException(status_code=500, detail="Internal server error") from e
    finally:
        put_conn(conn)
