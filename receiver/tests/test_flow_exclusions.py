"""Flow endpoints use the same view exclusions before aggregation and drill-down."""

import importlib
import json
import os
import sys
from collections import Counter
from unittest.mock import MagicMock

import pytest


PATHS = ('/api/flows/graph', '/api/flows/zone-matrix', '/api/flows/host-detail')
BOUNDS = {'time_from': '2026-01-01T00:00:00Z', 'time_to': '2026-01-03T00:00:00Z'}
EXCLUSIONS = [{
    'name': 'Routine allows from example gateway',
    'conditions': [
        {'field': 'rule_name_exact', 'operator': 'include', 'value': 'EXAMPLE-A-100'},
        {'field': 'hostname_exact', 'operator': 'include', 'value': 'example-gateway'},
        {'field': 'rule_action', 'operator': 'include', 'value': 'allow'},
    ],
}]
FILTERS = [{'field': 'protocol', 'operator': 'include', 'value': 'tcp'}]


def _load_flows(monkeypatch, connection):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    deps = MagicMock()
    deps.get_conn.return_value = connection
    monkeypatch.setitem(sys.modules, 'deps', deps)
    monkeypatch.delitem(sys.modules, 'routes.flows', raising=False)
    module = importlib.import_module('routes.flows')
    monkeypatch.setattr(module, 'get_config', lambda *args, **kwargs: None)
    if isinstance(connection, MagicMock):
        monkeypatch.setattr(module, '_lookup_ip_info', lambda *args: ({}, {}, {}))
    monkeypatch.setattr(module, 'load_identity_config', lambda *args: {})
    monkeypatch.setattr(module, 'annotate_ip', lambda cfg, ip, name: (name, None, None))
    app = FastAPI()
    app.include_router(module.router)
    monkeypatch.delitem(sys.modules, 'routes.stats', raising=False)
    stats_module = importlib.import_module('routes.stats')
    monkeypatch.setattr(stats_module, 'load_identity_config', lambda *args: {})
    monkeypatch.setattr(stats_module, 'annotate_record', lambda *args: None)
    app.include_router(stats_module.router)
    return TestClient(app), module, deps


@pytest.fixture
def flow_client(monkeypatch):
    connection = MagicMock()
    cursor = connection.cursor.return_value.__enter__.return_value
    cursor.fetchall.return_value = []
    cursor.fetchone.side_effect = [
        {'total_events': 0, 'allow_count': 0, 'block_count': 0,
         'unique_peers': 0, 'first_seen': None, 'last_seen': None,
         'asn_name': None, 'rdns': None, 'peers_out': None, 'peers_in': None},
        None,
        None,
    ]
    client, module, deps = _load_flows(monkeypatch, connection)
    return client, module, deps, cursor


def _reference_sankey(module, rows, dims, requested):
    """Recompute every candidate from the original rows, including tied ranks."""
    for size in range(requested, module.MIN_TOP_N - 1, -1):
        keep = []
        for i in range(3):
            totals = Counter()
            for row in rows:
                totals[row[i]] += row[3]
            keep.append(set(sorted(totals, key=totals.get, reverse=True)[:size]))
        merged = Counter()
        for row in rows:
            key = tuple(row[i] if row[i] in keep[i] else 'Other' for i in range(3))
            merged[key] += row[3]
        ordered = [(*key, count) for key, count in merged.most_common()]
        nodes, links = module._build_sankey(ordered, dims)
        if len(nodes) <= module.MAX_NODES and len(links) <= module.MAX_LINKS:
            return nodes, links, size


@pytest.mark.parametrize('requested', [3, 12, 15, 50])
def test_dense_graph_preserves_largest_fit_and_tied_layout_in_two_passes(flow_client, requested):
    _, module, _, _ = flow_client
    dims = ['direction', 'service_name', 'interface_in']
    # Include the literal Other so merge collisions and ties are exercised.
    rows = [(f'dir-{a}', 'Other' if b == 5 else f'service-{b}', f'interface-{c}',
             1 + (a + c) % 4) for a in range(25) for b in range(24) for c in range(0, 25, 5)]

    tracked = MagicMock()
    tracked.__iter__.return_value = rows
    actual = module._bounded_sankey(tracked, dims, requested)
    assert tracked.__iter__.call_count == 2
    tracked.scroll.assert_called_once_with(0, mode='absolute')
    assert actual == _reference_sankey(module, rows, dims, requested)
    assert sum(row['value'] for row in actual[1]) == 2 * sum(row[3] for row in rows)
    if requested == 50:
        assert actual[2] < requested


def test_graph_reports_cap_and_fetches_groups_once(flow_client):
    client, _, _, cursor = flow_client
    cursor.__iter__.return_value = [(str(a), str(b), str(a), 1)
                                    for a in range(60) for b in range(60)]
    response = client.get('/api/flows/graph?top_n=50')
    assert response.status_code == 200
    result = response.json()
    # 14x14 links on each side (13 named values plus Other).
    assert result['meta'] == {'requested_top_n': 50, 'applied_top_n': 13, 'capped': True}
    assert len(result['links']) == 392
    assert cursor.execute.call_count == 1
    cursor.fetchall.assert_not_called()


@pytest.mark.parametrize('path', PATHS)
def test_flow_requests_forward_filters_and_exclusions(flow_client, monkeypatch, path):
    client, module, deps, cursor = flow_client
    builder = MagicMock(return_value=('protocol = %s', ['tcp']))
    if path.endswith('host-detail'):
        monkeypatch.setattr(module, 'build_log_query', builder)
    else:
        monkeypatch.setattr('flow_queries.build_log_query', builder)
    encoded_groups, encoded_filters = json.dumps(EXCLUSIONS), json.dumps(FILTERS)
    response = client.get(path, params={
        **BOUNDS, 'ip': '192.0.2.10',
        'filter_rules': encoded_filters, 'exclude_groups': encoded_groups,
    })
    assert response.status_code == 200
    assert builder.call_args.kwargs['filter_rules'] == encoded_filters
    assert builder.call_args.kwargs['exclude_groups'] == encoded_groups
    log_queries = [call.args for call in cursor.execute.call_args_list
                   if 'FROM logs' in call.args[0]]
    assert log_queries
    for sql, params in log_queries:
        assert 'protocol = %s' in sql
        assert 'tcp' in params
    deps.put_conn.assert_called_once_with(deps.get_conn.return_value)


@pytest.mark.parametrize('path', PATHS)
@pytest.mark.parametrize('parameter', ['filter_rules', 'exclude_groups'])
def test_invalid_flow_filters_fail_before_database_access(flow_client, path, parameter):
    client, _, deps, _ = flow_client
    response = client.get(path, params={'ip': '192.0.2.10', parameter: '{invalid'})
    assert response.status_code == 400
    deps.get_conn.assert_not_called()


@pytest.fixture
def pg_flows(monkeypatch):
    dsn = os.environ.get('TEST_POSTGRES_DSN')
    if not dsn:
        pytest.skip('set TEST_POSTGRES_DSN for disposable PostgreSQL integration tests')
    import psycopg2

    connection = psycopg2.connect(dsn)
    with connection.cursor() as cur:
        cur.execute('''CREATE TEMP TABLE logs (
            id INTEGER, timestamp TIMESTAMPTZ, log_type TEXT,
            src_ip INET, dst_ip INET, protocol TEXT, dst_port INTEGER,
            rule_name TEXT, rule_desc TEXT, rule_action TEXT, hostname TEXT,
            interface_in TEXT, interface_out TEXT, service_name TEXT,
            direction TEXT, asn_name TEXT, rdns TEXT,
            event_source TEXT, ips_signature_id TEXT, raw_log TEXT, threat_score INTEGER)''')
        cur.execute('''CREATE TEMP TABLE unifi_clients (
            ip INET, device_name TEXT, hostname TEXT, oui TEXT,
            network TEXT, vlan INTEGER, mac TEXT, last_seen TIMESTAMPTZ)''')
        cur.execute('''CREATE TEMP TABLE unifi_devices (
            ip INET, device_name TEXT, model TEXT, mac TEXT, updated_at TIMESTAMPTZ)''')
        rows = [
            (1, '192.0.2.10', '198.51.100.20', 'tcp', 443, 'allow', 'example-gateway', None, None, '', 'firewall'),
            (2, '198.51.100.20', '192.0.2.10', 'tcp', 443, 'block', 'example-gateway', None, None, '', 'firewall'),
            (3, '192.0.2.10', '198.51.100.30', 'tcp', 443, 'allow', 'other-gateway', None, None, '', 'firewall'),
            (4, '192.0.2.10', '198.51.100.20', 'tcp', 443, 'allow', 'example-gateway', 'unifi_ips', '1234567', '', 'firewall'),
            (5, '192.0.2.10', '198.51.100.20', 'tcp', 443, None, 'example-gateway', None, None,
             'CEF:0|Ubiquiti|UniFi Network|10.0.0|200|Threat Detected|7|act=blocked', 'system'),
            (6, '192.0.2.10', '198.51.100.20', 'udp', 53, 'allow', 'other-gateway', None, None, '', 'firewall'),
        ]
        cur.executemany('''INSERT INTO logs
            (id,src_ip,dst_ip,protocol,dst_port,rule_action,hostname,
             event_source,ips_signature_id,raw_log,log_type,timestamp,
             rule_name,rule_desc,interface_in,interface_out,service_name,direction)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'2026-01-02T12:00:00Z',
                    'EXAMPLE-A-100','Example routine event','br-example','eth-example','Example','outbound')''', rows)
        cur.execute('''INSERT INTO logs
            SELECT 7,'2020-01-01T00:00:00Z',log_type,src_ip,dst_ip,protocol,dst_port,
                   rule_name,rule_desc,rule_action,hostname,interface_in,interface_out,
                   service_name,direction,asn_name,rdns,event_source,ips_signature_id,raw_log,threat_score
            FROM logs WHERE id=3''')
    connection.commit()
    client, _, _ = _load_flows(monkeypatch, connection)
    client.synthetic_connection = connection
    yield client
    connection.close()


def _flow_params(groups=EXCLUSIONS):
    return {**BOUNDS, 'log_type': 'firewall,system',
            'filter_rules': json.dumps(FILTERS), 'exclude_groups': json.dumps(groups)}


def test_graph_and_zone_totals_match_same_filtered_records(pg_flows):
    params = _flow_params()
    graph = pg_flows.get('/api/flows/graph', params=params)
    matrix = pg_flows.get('/api/flows/zone-matrix', params=params)
    assert graph.status_code == matrix.status_code == 200
    assert sum(node['value'] for node in graph.json()['nodes'] if node['type'] == 'src_ip') == 4
    cells = matrix.json()['cells']
    assert len(cells) == 1
    assert cells[0]['total'] == 4
    assert cells[0]['allow_count'] == 2
    assert cells[0]['block_count'] == 1


def test_host_summary_peers_and_ports_share_exclusion_scope(pg_flows):
    response = pg_flows.get('/api/flows/host-detail', params={**_flow_params(), 'ip': '192.0.2.10'})
    assert response.status_code == 200
    data = response.json()
    assert data['summary']['total_events'] == 4
    assert data['summary']['allow_count'] == 2
    assert data['summary']['block_count'] == 1
    assert {row['peer_ip']: row['count'] for row in data['peers_as_source']} == {
        '198.51.100.20': 2, '198.51.100.30': 1}
    assert {row['peer_ip']: row['count'] for row in data['peers_as_destination']} == {'198.51.100.20': 1}
    assert len(data['ports']) == 1
    assert data['ports'][0]['dst_port'] == 443
    assert data['ports'][0]['count'] == 4


@pytest.mark.parametrize('groups,expected', [([], 5), ([{
    'conditions': [{'field': 'hostname_exact', 'operator': 'include', 'value': 'example-gateway'}],
}], 3)])
def test_empty_profile_and_broad_profile_preserve_security_records(pg_flows, groups, expected):
    response = pg_flows.get('/api/flows/zone-matrix', params=_flow_params(groups))
    assert response.status_code == 200
    assert sum(cell['total'] for cell in response.json()['cells']) == expected


@pytest.mark.parametrize('excluded,expected', [('198.51.100.20', 1), ('198.51.100.0/24', 0)])
def test_exclude_host_matches_graph_matrix_pairs_csv_and_drilldown(pg_flows, excluded, expected):
    import csv
    import io
    filters = [*FILTERS, {'field': 'ip', 'operator': 'exclude', 'value': excluded}]
    params = {**BOUNDS, 'filter_rules': json.dumps(filters)}
    graph = pg_flows.get('/api/flows/graph', params=params)
    matrix = pg_flows.get('/api/flows/zone-matrix', params=params)
    pairs = pg_flows.get('/api/stats/ip-pairs', params=params)
    exported = pg_flows.get('/api/stats/ip-pairs/csv', params=params)
    detail = pg_flows.get('/api/flows/host-detail', params={**params, 'ip': '192.0.2.10'})
    for response in (graph, matrix, pairs, exported, detail):
        assert response.status_code == 200, response.text
    assert sum(node['value'] for node in graph.json()['nodes'] if node['type'] == 'src_ip') == expected
    assert sum(cell['total'] for cell in matrix.json()['cells']) == expected
    assert sum(pair['total_count'] for pair in pairs.json()['pairs']) == expected
    rows = list(csv.DictReader(io.StringIO(exported.text)))
    assert sum(int(row['allow_count']) + int(row['block_count']) for row in rows) == expected
    assert detail.json()['summary']['total_events'] == expected


@pytest.mark.parametrize('path', ['/api/stats/ip-pairs', '/api/stats/ip-pairs/csv'])
def test_invalid_pair_filters_fail_before_database_access(flow_client, path):
    client, _, deps, _ = flow_client
    response = client.get(path, params={'filter_rules': json.dumps([
        {'field': 'ip', 'operator': 'exclude', 'value': 'not-an-address'}])})
    assert response.status_code == 400
    deps.get_conn.assert_not_called()


def test_saved_flow_filters_validate_same_conditions():
    from query_helpers import validate_view_filters
    base = {'dims': ['src_ip', 'dst_port', 'dst_ip'], 'topN': 15,
            'activeActions': ['allow', 'block'], 'activeDirections': ['outbound'],
            'filter_rules': [{'field': 'ip', 'operator': 'exclude', 'value': '192.0.2.0/24'}]}
    assert validate_view_filters(base) is None
    assert validate_view_filters({**base, 'filter_rules': [
        {'field': 'ip', 'operator': 'exclude', 'value': 'invalid'}]}) is not None
    assert validate_view_filters({**base, 'filter_rules': '[]'}) == 'filter_rules must be an array'
    assert validate_view_filters({**base, 'exclude_groups': EXCLUSIONS}) is None
    assert validate_view_filters({**base, 'exclude_groups': [{'conditions': []}]}) is not None


def test_zone_pair_count_preserves_null_and_host_address_semantics(pg_flows):
    connection = pg_flows.synthetic_connection
    with connection.cursor() as cursor:
        cursor.execute('DELETE FROM logs')
        cursor.executemany("""INSERT INTO logs
            (id,timestamp,log_type,src_ip,dst_ip,interface_in,interface_out)
            VALUES (%s,'2026-01-02T12:00:00Z','firewall',%s,%s,'br-example','eth-example')""", [
            (1, '192.0.2.1/24', '198.51.100.2/24'),
            (2, '192.0.2.1/32', '198.51.100.2/32'),
            (3, '2001:db8::1/48', '2001:db8:1::2/64'),
            (4, '2001:db8::1/128', '2001:db8:1::2/128'),
            (5, None, '198.51.100.2'),
            (6, '192.0.2.1', None),
        ])
    connection.commit()
    response = pg_flows.get('/api/flows/zone-matrix', params=BOUNDS)
    assert response.status_code == 200
    assert response.json()['cells'][0]['unique_pairs'] == 2
    assert response.json()['cells'][0]['total'] == 6


def test_graph_groups_host_addresses_before_text_formatting(pg_flows):
    conn = pg_flows.synthetic_connection
    with conn.cursor() as cur:
        cur.execute("DELETE FROM logs")
        cur.executemany("""INSERT INTO logs
            (timestamp,log_type,src_ip,dst_ip,dst_port,protocol,service_name)
            VALUES ('2026-01-02T12:00:00Z','firewall',%s,%s,%s,%s,%s)""", [
            ('192.0.2.1/24', '2001:db8::2/64', None, 'TCP', None),
            ('192.0.2.1/32', '2001:db8::2/128', None, 'tcp', 'Unknown'),
            ('192.0.2.1', '2001:db8::2', 443, 'tcp', 'HTTPS'),
        ])
    conn.commit()
    for dimensions, labels in [
        ('src_ip,dst_port,dst_ip', {'192.0.2.1': 3, 'Unknown': 2, '443': 1, '2001:db8::2': 3}),
        ('protocol,service_name,src_ip', {'tcp': 3, 'Unknown': 2, 'HTTPS': 1, '192.0.2.1': 3}),
    ]:
        response = pg_flows.get('/api/flows/graph', params={**BOUNDS, 'dimensions': dimensions})
        assert response.status_code == 200
        assert {v['label']: v['value'] for v in response.json()['nodes']} == labels


def test_host_peer_summary_handles_masks_nulls_self_and_no_events(pg_flows):
    conn = pg_flows.synthetic_connection
    host = '192.0.2.1'
    with conn.cursor() as cur:
        cur.execute("DELETE FROM logs")
        cur.executemany("""INSERT INTO logs
            (timestamp,log_type,src_ip,dst_ip,rule_action,asn_name,rdns)
            VALUES ('2026-01-02T12:00:00Z','firewall',%s,%s,%s,%s,%s)""", [
            (host, '2001:db8::2/64', 'allow', 'A', 'a.example.test'),
            (host, '2001:db8::2', 'block', 'B', 'b.example.test'),
            ('2001:db8::2', host, 'allow', 'C', None),
            (host, host, 'block', 'D', None),
            (host, None, None, None, None),
            (None, host, 'allow', None, None),
        ])
    conn.commit()
    response = pg_flows.get('/api/flows/host-detail', params={**BOUNDS, 'ip': host})
    assert response.status_code == 200
    data = response.json()
    assert data['summary']['total_events'] == 6
    assert data['summary']['unique_peers'] == 2
    assert data['summary']['allow_count'] == 3
    assert data['summary']['block_count'] == 2
    assert (data['asn_name'], data['rdns']) == ('D', 'b.example.test')
    assert sorted(p['peer_ip'] for p in data['peers_as_source']) == [host, '2001:db8::2', '2001:db8::2']
    assert sorted(p['peer_ip'] for p in data['peers_as_destination']) == [host, '2001:db8::2']
    empty = pg_flows.get('/api/flows/host-detail', params={**BOUNDS, 'ip': '192.0.2.99'}).json()
    assert empty['summary'] == {'total_events': 0, 'allow_count': 0, 'block_count': 0,
                                'unique_peers': 0, 'first_seen': None, 'last_seen': None}
    assert empty['peers_as_source'] == empty['peers_as_destination'] == []


def test_pair_export_service_mode_ignores_nulls_and_retains_tie_order(pg_flows):
    import csv
    import io

    conn = pg_flows.synthetic_connection
    with conn.cursor() as cur:
        cur.execute("DELETE FROM logs")
        cur.executemany("""INSERT INTO logs
            (timestamp,log_type,src_ip,dst_ip,dst_port,protocol,service_name,rule_action)
            VALUES ('2026-01-02T12:00:00Z','firewall','192.0.2.12','2001:db8::2',%s,%s,%s,%s)""", [
            (443, 'TCP', None, 'allow'), (443, 'TCP', None, 'block'),
            (443, 'tcp', 'Beta', 'allow'), (443, 'tcp', 'Alpha', 'redirect'),
            (80, 'TCP', 'Other', 'allow'), (80, 'tcp', 'HTTPS', 'allow'),
            (80, 'TCP', 'Other', 'allow'), (53, 'UDP', None, 'block'),
        ])
        cur.execute("""SELECT dst_port,MODE() WITHIN GROUP (ORDER BY service_name),
                              COUNT(*) FILTER (WHERE rule_action='allow'),
                              COUNT(*) FILTER (WHERE rule_action='block')
                       FROM logs GROUP BY dst_port ORDER BY COUNT(*) DESC""")
        expected = cur.fetchall()
    conn.commit()
    response = pg_flows.get('/api/stats/ip-pairs/csv', params=BOUNDS)
    assert response.status_code == 200
    rows = list(csv.DictReader(io.StringIO(response.text)))
    assert [(int(r['port']), r['service'] or None, int(r['allow_count']), int(r['block_count']))
            for r in rows] == expected


def test_inventory_timestamp_ties_choose_consistent_graph_and_host_names(pg_flows):
    conn = pg_flows.synthetic_connection
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO unifi_clients(ip,device_name,hostname,last_seen) VALUES
            ('192.0.2.10','Zulu',NULL,now()), ('192.0.2.10',NULL,'Alpha',now()),
            ('192.0.2.10','Beta',NULL,now());
            INSERT INTO unifi_devices(ip,device_name,model) VALUES
            ('198.51.100.20','Zulu',NULL), ('198.51.100.20',NULL,'Alpha'),
            ('198.51.100.20','Delta',NULL)""")
    conn.commit()
    graph = pg_flows.get('/api/flows/graph', params=_flow_params()).json()
    for ip, name in [('192.0.2.10', 'Beta'), ('198.51.100.20', 'Delta')]:
        host = pg_flows.get('/api/flows/host-detail', params={**_flow_params(), 'ip': ip}).json()
        assert graph['device_names'][ip] == host['device_name'] == name
