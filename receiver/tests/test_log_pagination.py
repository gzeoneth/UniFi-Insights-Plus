"""Fast browsing API checks; optional SQL coverage uses disposable PG temp tables."""

import importlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from log_pagination import decode_cursor, encode_cursor, filter_fingerprint
from query_helpers import build_ip_condition


@pytest.fixture
def logs_api(monkeypatch):
    monkeypatch.delitem(sys.modules, 'routes.logs', raising=False)
    deps = MagicMock()
    monkeypatch.setitem(sys.modules, 'deps', deps)
    monkeypatch.setitem(sys.modules, 'db', MagicMock())
    monkeypatch.setitem(sys.modules, 'ip_identity', MagicMock())
    logs = importlib.import_module('routes.logs')
    monkeypatch.setattr(logs, '_annotate_logs', lambda rows: None)
    app = FastAPI()
    app.include_router(logs.router)
    return TestClient(app), logs, deps


def test_no_count_fast_path_is_one_bounded_page_query(logs_api):
    api, logs, deps = logs_api
    cur = deps.get_conn.return_value.cursor.return_value.__enter__.return_value
    stamp = datetime.now(timezone.utc)
    cur.fetchall.return_value = [{'id': i, 'timestamp': stamp} for i in (3, 2, 1)]
    result = api.get('/api/logs', params={'count_mode': 'none', 'per_page': 2}).json()
    assert result['total'] is result['pages'] is result['view_counts'] is None
    assert result['timings']['count_ms'] is None
    assert result['timings']['query_ms'] >= 0
    assert result['has_more'] is True
    assert [row['id'] for row in result['data']] == [3, 2]
    assert cur.execute.call_count == 1
    query, params = cur.execute.call_args.args
    assert 'COUNT(' not in query and params[-2:] == [3, 0]
    assert 'ORDER BY timestamp DESC, id DESC' in query


def test_legacy_default_still_counts(logs_api):
    api, _, deps = logs_api
    cur = deps.get_conn.return_value.cursor.return_value.__enter__.return_value
    cur.fetchone.return_value = {'total': 10}
    cur.fetchall.return_value = []
    result = api.get('/api/logs', params={'per_page': 2}).json()
    assert result['total'] == 10 and result['pages'] == 5
    assert result['view_counts'] == {'total': 10, 'visible': 10, 'hidden': 0}
    assert result['timings']['count_ms'] >= 0
    assert any('COUNT(*)' in call.args[0] for call in cur.execute.call_args_list)


def test_table_projection_keeps_identity_ips_and_cursor_without_detail_fields(logs_api, monkeypatch):
    api, logs, deps = logs_api
    cur = deps.get_conn.return_value.cursor.return_value.__enter__.return_value
    stamp = datetime.now(timezone.utc)
    columns = (*logs._TABLE_COLUMNS, 'src_device_name', 'dst_device_name', '_cursor_max_id')
    cur.description = [(name,) for name in columns]
    values = dict(timestamp=stamp, src_ip='192.0.2.8', src_device_name='Example client',
                  hostname='example-gateway', event_source='unifi_ips', ips_signature_id='20',
                  rule_name='Example', ips_signature='Example signal', threat_score=59,
                  threat_categories=['Example category'], abuse_hostnames='example.test')
    cur.__iter__.return_value = [tuple({**values, 'id': i, '_cursor_max_id': 3}.get(key) for key in columns)
                                 for i in (3, 2)]

    def annotate(cfg, row):
        deps.put_conn.assert_called_once_with(deps.get_conn.return_value)
        row['src_identity_source'] = 'inventory_or_log'
        row['src_device_vlan'] = 99

    monkeypatch.setattr(logs, 'annotate_record', annotate)
    resp = api.get('/api/logs', params={'projection': 'table', 'count_mode': 'none',
                                         'pagination': 'cursor', 'per_page': 1})
    assert resp.status_code == 200, resp.text
    page = resp.json()
    assert page['has_more'] and page['next_cursor']
    assert page['total'] is None and len(page['data']) == 1
    item = page['data'][0]
    assert item['id'] == 3 and item['timestamp'] == stamp.isoformat()
    assert item['src_device_vlan'] == 99
    assert item['src_identity_source'] == 'inventory_or_log'
    for key, value in values.items():
        if key != 'timestamp':
            assert item[key] == value
    sql = cur.execute.call_args.args[0]
    assert 'page.*' not in sql
    assert cur.execute.call_count == 1 and 'MAX(id)' in sql
    assert '_cursor_max_id' not in item
    for field in ('raw_log', 'abuse_last_reported', 'created_at', 'ingest_id', 'geo_lat'):
        assert field not in item and f'page.{field}' not in sql


def test_unknown_projection_rejected_before_checkout(logs_api):
    api, _, deps = logs_api
    assert api.get('/api/logs?projection=invalid').status_code == 422
    deps.get_conn.assert_not_called()


@pytest.mark.parametrize('per_page', [500, 1000])
def test_large_pages_are_bounded_and_preserve_has_more(logs_api, per_page):
    api, _, deps = logs_api
    cur = deps.get_conn.return_value.cursor.return_value.__enter__.return_value
    stamp = datetime.now(timezone.utc)
    cur.fetchall.return_value = [
        {'id': i, 'timestamp': stamp} for i in range(per_page + 1, 0, -1)
    ]
    response = api.get('/api/logs', params={'count_mode': 'none', 'per_page': per_page})
    assert response.status_code == 200
    result = response.json()
    assert len(result['data']) == result['per_page'] == per_page
    assert result['has_more'] is True
    assert result['data'][-1]['id'] == 2
    assert cur.execute.call_args.args[1][-2:] == [per_page + 1, 0]


@pytest.mark.parametrize('per_page', [0, -1, 1001])
def test_page_size_limit_rejects_unbounded_requests_before_database(logs_api, per_page):
    api, _, deps = logs_api
    assert api.get('/api/logs', params={'per_page': per_page}).status_code == 422
    deps.get_conn.assert_not_called()


@pytest.mark.parametrize('params', [
    {'count_mode': 'estimate'}, {'pagination': 'key'},
    {'cursor': 'bad'}, {'pagination': 'cursor', 'cursor': 'bad'},
    {'pagination': 'cursor', 'sort': 'src_ip'},
    {'pagination': 'cursor', 'order': 'random'},
    {'pagination': 'cursor', 'page': 2},
])
def test_invalid_cursor_options_rejected_before_database(logs_api, params):
    api, _, deps = logs_api
    assert api.get('/api/logs', params=params).status_code == 400
    deps.get_conn.assert_not_called()


def test_fingerprint_normalizes_json_but_covers_filters_sort_and_exclusions():
    rules = [{'field': 'src_ip', 'value': '192.0.2.1', 'operator': 'include'}]
    a = {'filter_rules': json.dumps(rules), 'order': 'desc'}
    b = {'order': 'desc', 'filter_rules': rules}
    assert filter_fingerprint(a) == filter_fingerprint(b)
    assert filter_fingerprint(a) != filter_fingerprint({**a, 'order': 'asc'})
    assert filter_fingerprint(a) != filter_fingerprint({**a, 'exclude_groups': []})


@pytest.mark.parametrize('token', ['?', 'A' * 3000, encode_cursor([]), encode_cursor({})])
def test_malformed_cursor_fails_closed(token):
    with pytest.raises(HTTPException):
        decode_cursor(token, 'synthetic')


@pytest.mark.parametrize('value,fragment,parameter', [
    ('192.0.2.1', '= %s::inet', '192.0.2.1'),
    ('2001:db8:0::1', '= %s::inet', '2001:db8::1'),
    ('192.0.2.99/24', '<<= %s::inet', '192.0.2.0/24'),
    ('2001:db8:abcd::1/32', '<<= %s::inet', '2001:db8::/32'),
    ('192.0.2.', 'LIKE %s', '%192.0.2.%'),
    ('contains:192.0.2.1', 'LIKE %s', '%192.0.2.1%'),
    ('2001:db8:', 'LIKE %s', '%2001:db8:%'),
    ('contains:%_', 'LIKE %s', r'%\%\_%'),
])
def test_basic_ip_mode_detection(value, fragment, parameter):
    predicate, params = build_ip_condition(value, ('src_ip', 'dst_ip'))
    assert fragment in predicate and params == [parameter, parameter]
    negative, negative_params = build_ip_condition('!' + value, ('src_ip', 'dst_ip'))
    assert 'IS NOT TRUE' in negative and negative_params == params


@pytest.mark.parametrize('value', ['192.0.2.0/999', 'fe80::1%eth0', 'contains:', '!'])
def test_bad_typed_ip_filters_are_not_silent_substring_matches(value):
    with pytest.raises(HTTPException):
        build_ip_condition(value, ('src_ip',))


@pytest.fixture
def pg_api(logs_api):
    dsn = os.environ.get('TEST_POSTGRES_DSN')
    if not dsn:
        pytest.skip('set TEST_POSTGRES_DSN to a disposable local PostgreSQL')
    import psycopg2
    from psycopg2.extensions import parse_dsn
    assert parse_dsn(dsn).get('host') in ('localhost', '127.0.0.1', '::1')
    api, logs, deps = logs_api
    conn = psycopg2.connect(dsn)
    with conn.cursor() as cur:
        cur.execute('''CREATE TEMP TABLE logs (
            id BIGSERIAL PRIMARY KEY, timestamp TIMESTAMPTZ NOT NULL,
            log_type TEXT, src_ip INET, dst_ip INET, mac_address TEXT,
            src_device_name TEXT, dst_device_name TEXT, rule_name TEXT,
            event_source TEXT, ips_signature_id TEXT, raw_log TEXT,
            protocol TEXT, rule_action TEXT);
            CREATE TEMP TABLE unifi_clients (
                ip INET, mac TEXT, device_name TEXT, hostname TEXT,
                oui TEXT, last_seen TIMESTAMPTZ);
            CREATE TEMP TABLE unifi_devices (
                ip INET, mac TEXT, device_name TEXT, model TEXT,
                updated_at TIMESTAMPTZ);''')
    conn.commit()
    deps.get_conn.return_value = conn
    yield api, logs, conn
    conn.close()


@pytest.mark.parametrize('order', ['asc', 'desc'])
def test_cursor_ties_frozen_window_new_inserts_counts_and_back(pg_api, order):
    api, logs, conn = pg_api
    now = datetime.now(timezone.utc)
    with conn.cursor() as cur:
        cur.executemany('INSERT INTO logs(timestamp,log_type,src_ip,raw_log) VALUES (%s,%s,%s,%s)', [
            (now - timedelta(minutes=15 + i // 3), 'firewall', '192.0.2.1', 'synthetic')
            for i in range(13)])
        cur.execute('SELECT id FROM logs ORDER BY timestamp ' + order + ', id ' + order)
        expected = [row[0] for row in cur.fetchall()]
    conn.commit()
    params = {'pagination': 'cursor', 'count_mode': 'none', 'time_range': '1h',
              'per_page': 4, 'order': order, 'src_ip': '192.0.2.1'}
    response = api.get('/api/logs', params=params)
    assert response.status_code == 200, response.text
    first = result = response.json()
    found = [row['id'] for row in result['data']]
    with conn.cursor() as cur:
        # A late-arriving old event and a new event must not enter this traversal.
        cur.executemany('INSERT INTO logs(timestamp,log_type,src_ip,raw_log) VALUES (%s,%s,%s,%s)', [
            (now - timedelta(minutes=16), 'firewall', '192.0.2.1', 'late arrival'),
            (now + timedelta(seconds=1), 'firewall', '192.0.2.1', 'new arrival'),
        ])
    conn.commit()
    while result['has_more']:
        result = api.get('/api/logs', params={**params, 'cursor': result['next_cursor']}).json()
        assert result['window'] == first['window']
        found.extend(row['id'] for row in result['data'])
    assert found == expected and len(set(found)) == 13
    assert result['next_cursor'] is None
    recount = api.get('/api/logs', params={**params, 'cursor': first['page_cursor'], 'count_mode': 'exact'}).json()
    assert recount['total'] == 13 and recount['pages'] == 4
    assert recount['data'] == first['data'] and recount['window'] == first['window']
    for change in ({'src_ip': '192.0.2.2'}, {'order': 'asc' if order == 'desc' else 'desc'},
                   {'time_range': '24h'}, {'exclude_groups': '[]'}):
        assert api.get('/api/logs', params={**params, 'cursor': first['page_cursor'], **change}).status_code == 400


def test_large_cursor_pages_cover_every_row_once_with_frozen_count(pg_api):
    api, _, conn = pg_api
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO logs(timestamp,log_type,src_ip,raw_log)
            SELECT now() - interval '1 minute', 'dns', '192.0.2.10'::inet,
                'synthetic query ' || n FROM generate_series(1,1205) AS n""")
    conn.commit()
    params = {'pagination': 'cursor', 'count_mode': 'none', 'per_page': 1000,
              'time_range': '1h', 'order': 'asc', 'log_type': 'dns'}
    first_response = api.get('/api/logs', params=params)
    assert first_response.status_code == 200, first_response.text
    first = first_response.json()
    assert len(first['data']) == 1000 and first['has_more'] is True
    second_response = api.get('/api/logs', params={**params, 'cursor': first['next_cursor']})
    assert second_response.status_code == 200, second_response.text
    second = second_response.json()
    assert len(second['data']) == 205 and second['has_more'] is False
    assert second['next_cursor'] is None and second['window'] == first['window']
    assert [row['id'] for row in first['data'] + second['data']] == list(range(1, 1206))
    recount = api.get('/api/logs', params={
        **params, 'cursor': first['page_cursor'], 'count_mode': 'exact'
    }).json()
    assert recount['total'] == 1205 and recount['pages'] == 2
    assert recount['data'] == first['data']


def test_table_projection_preserves_raw_search_counts_and_cursor_boundaries(pg_api):
    api, _, conn = pg_api
    with conn.cursor() as cur:
        cur.execute("""ALTER TABLE logs
            ADD COLUMN direction text, ADD COLUMN src_port integer, ADD COLUMN dst_port integer,
            ADD COLUMN service_name text, ADD COLUMN rule_desc text,
            ADD COLUMN interface_in text, ADD COLUMN interface_out text,
            ADD COLUMN hostname text, ADD COLUMN dns_query text, ADD COLUMN dhcp_event text,
            ADD COLUMN wifi_event text, ADD COLUMN geo_country text, ADD COLUMN asn_name text,
            ADD COLUMN abuse_hostnames text, ADD COLUMN threat_score integer,
            ADD COLUMN threat_categories text[], ADD COLUMN remote_ip inet, ADD COLUMN rdns text,
            ADD COLUMN ips_signature text, ADD COLUMN ips_severity smallint, ADD COLUMN ips_risk text,
            ADD COLUMN occurrence_count integer, ADD COLUMN last_seen_at timestamptz,
            ADD COLUMN created_at timestamptz DEFAULT NOW()""")
        cur.execute("""INSERT INTO logs(timestamp,src_ip,dst_ip,raw_log,ips_signature_id,threat_categories)
            SELECT now() - interval '1 minute', '192.0.2.10', '2001:db8::3',
                   CASE WHEN n=2 THEN 'unrelated' ELSE 'sample-event' END, '56', ARRAY['sample']
            FROM generate_series(1,4) AS n""")
        cur.execute("""INSERT INTO unifi_clients(ip,device_name) VALUES ('192.0.2.10', 'Sample')""")
    conn.commit()
    params = {'pagination': 'cursor', 'per_page': 2, 'search': 'sample-event'}
    full = api.get('/api/logs', params=params).json()
    params['cursor'] = full['page_cursor']
    params['projection'] = 'table'
    table = api.get('/api/logs', params=params).json()
    assert table['total'] == full['total'] == 3
    assert table['next_cursor'] == full['next_cursor']
    for row, original in zip(table['data'], full['data'], strict=True):
        assert 'raw_log' not in row and original['raw_log'] == 'sample-event'
        assert row['src_device_name'] == 'Sample'
        assert row['threat_categories'] == ['sample'] and row['ips_signature_id'] == '56'
        assert row == {key: original[key] for key in row}
    following = api.get('/api/logs', params={**params, 'cursor': table['next_cursor']}).json()
    assert [row['id'] for row in table['data'] + following['data']] == [4, 3, 1]
    assert not following['has_more']
    alternate = api.get('/api/logs?projection=table&sort=created_at&order=asc').json()
    assert [row['id'] for row in alternate['data']] == [1, 2, 3, 4]


@pytest.mark.parametrize('value,expected', [
    ('192.0.2.1', [1]), ('!192.0.2.1', [2, 3, 4, 5]),
    ('192.0.2.0/24', [1, 2]), ('!192.0.2.0/24', [3, 4, 5]),
    ('2001:db8::/32', [4]), ('!2001:db8::/32', [1, 2, 3, 5]),
    ('contains:192.0.2.1', [1, 2]), ('!contains:192.0.2.1', [3, 4, 5]),
])
def test_basic_ip_postgres_truth_table(pg_api, value, expected):
    api, _, conn = pg_api
    with conn.cursor() as cur:
        cur.executemany('INSERT INTO logs(timestamp,src_ip,dst_ip) VALUES (now(),%s,%s)', [
            ('192.0.2.1', None), (None, '192.0.2.10'),
            (None, '198.51.100.1'), ('2001:db8::1', None), (None, None),
        ])
    conn.commit()
    response = api.get('/api/logs', params={'ip': value, 'order': 'asc'})
    assert response.status_code == 200, response.text
    assert [row['id'] for row in response.json()['data']] == expected


@pytest.mark.parametrize('count_mode', ['none', 'exact'])
def test_empty_cursor_still_freezes_global_horizon(pg_api, count_mode):
    api, _, conn = pg_api
    params = {'pagination': 'cursor', 'count_mode': count_mode, 'log_type': 'dns'}
    empty = api.get('/api/logs', params=params).json()
    assert empty['data'] == [] and empty['page_cursor'] and not empty['has_more']
    with conn.cursor() as cur:
        cur.execute("INSERT INTO logs(timestamp,log_type) VALUES (now() - interval '1 minute', 'wifi')")
    conn.commit()
    unrelated = api.get('/api/logs', params=params).json()
    assert unrelated['page_cursor'] != empty['page_cursor'] and unrelated['data'] == []
    with conn.cursor() as cur:
        cur.execute("INSERT INTO logs(timestamp,log_type) VALUES (now() - interval '1 minute', 'dns')")
    conn.commit()
    for previous in (empty, unrelated):
        repeated = api.get('/api/logs', params={
            **params, 'cursor': previous['page_cursor'], 'count_mode': 'exact',
        }).json()
        assert repeated['data'] == [] and repeated['total'] == 0
        assert repeated['view_counts'] == {'total': 0, 'visible': 0, 'hidden': 0}
    fresh = api.get('/api/logs', params=params).json()
    assert [row['id'] for row in fresh['data']] == [2]
    assert '_cursor_max_id' not in fresh['data'][0]


def test_page_resolves_latest_inventory_once_without_changing_event_multiplicity(pg_api):
    api, _, conn = pg_api
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO unifi_clients(mac,ip,device_name,hostname,last_seen) VALUES
            ('expired','192.0.2.1','No timestamp',NULL,NULL),
            ('old','192.0.2.1','Old name',NULL,now() - interval '2 hours'),
            ('active','192.0.2.1',NULL,'current.example.test',now()),
            ('router','192.0.2.3','Transit',NULL,now());
            INSERT INTO unifi_devices(mac,ip,device_name,model,updated_at) VALUES
            ('infra','192.0.2.1','Device',NULL,now()),
            ('before','2001:db8::1','Old switch',NULL,now() - interval '1 hour'),
            ('after','2001:db8::1',NULL,'Latest switch',now());
            INSERT INTO logs(timestamp,src_ip,dst_ip,mac_address,src_device_name,dst_device_name) VALUES
            (now(),'192.0.2.1','2001:db8::1','router','Transit',NULL),
            (now(),'192.0.2.1','2001:db8::1',NULL,NULL,'Stored destination'),
            (now(),'2001:db8::1','192.0.2.1',NULL,NULL,NULL),
            (now(),'198.51.100.3',NULL,'router','Transit',NULL),
            (now(),NULL,NULL,NULL,'Stored source',NULL)""")
    conn.commit()
    params = {'pagination': 'cursor', 'count_mode': 'none', 'order': 'asc'}
    first = api.get('/api/logs', params=params).json()
    assert [(r['id'], r['src_device_name'], r['dst_device_name']) for r in first['data']] == [
        (1, 'current.example.test', 'Latest switch'),
        (2, 'current.example.test', 'Stored destination'),
        (3, 'Latest switch', 'current.example.test'),
        (4, None, None), (5, 'Stored source', None),
    ]
    with conn.cursor() as cur:
        cur.execute("UPDATE unifi_clients SET hostname='changed.example.test' WHERE mac='active'")
    conn.commit()
    same = api.get('/api/logs', params={**params, 'cursor': first['page_cursor']}).json()
    assert same['data'][0]['src_device_name'] == 'changed.example.test'


def test_exact_cursor_count_and_page_share_frozen_horizon(logs_api):
    api, _, deps = logs_api
    cur = deps.get_conn.return_value.cursor.return_value.__enter__.return_value
    cur.fetchone.return_value = {'total': 3, 'max_id': 41}
    cur.fetchall.return_value = []
    result = api.get('/api/logs', params={'pagination': 'cursor'}).json()
    assert result['view_counts'] == {'total': 3, 'visible': 3, 'hidden': 0}
    count, page = cur.execute.call_args_list
    assert 'MAX(id)' in count.args[0] and 'id <=' not in count.args[0]
    assert 'id <= %s' in page.args[0] and page.args[1][-3] == 41


def test_profile_count_uses_complete_projection_or_exact_raw_fallback(pg_api, monkeypatch):
    import dashboard_source
    api, logs, conn = pg_api
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO logs(timestamp,log_type,rule_action,raw_log,event_source) VALUES
            (now(),'firewall','allow','ordinary',NULL),
            (now(),'firewall','allow','CEF:0|Threat example',NULL),
            (now(),'firewall','allow','parsed','unifi_ips'),
            (now(),'firewall','block','ordinary',NULL),
            (now(),'wifi',NULL,NULL,NULL);
            CREATE TEMP TABLE dashboard_events AS
                SELECT id,timestamp,log_type,rule_action,
                       event_source IS NOT DISTINCT FROM 'unifi_ips' AS security_ips,
                       COALESCE(raw_log LIKE 'CEF:%',false) AS security_cef FROM logs""")
    conn.commit()
    state = dict(healthy=True, schema_version=1, complete=True)
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', 'true')
    monkeypatch.setattr(dashboard_source, 'snapshot_state', lambda cur: state)
    count = MagicMock(wraps=logs.query_view_counts)
    monkeypatch.setattr(logs, 'query_view_counts', count)
    profile = json.dumps([{'conditions': [
        {'field': 'rule_action', 'operator': 'include', 'value': 'allow'}]}])
    params = {'pagination': 'cursor', 'log_type': 'firewall', 'exclude_groups': profile}
    first = api.get('/api/logs', params=params).json()
    assert count.call_args.kwargs['source'] == 'dashboard_events'
    assert first['view_counts'] == {'total': 4, 'hidden': 1, 'visible': 3}
    assert [r['id'] for r in first['data']] == [4, 3, 2]
    with conn.cursor() as cur:
        cur.execute("""INSERT INTO logs(timestamp,log_type,rule_action)
                         VALUES (now() - interval '1 minute','firewall','block');
            INSERT INTO dashboard_events
                SELECT id,timestamp,log_type,rule_action,false,false FROM logs WHERE id=6""")
    conn.commit()
    same = api.get('/api/logs', params={**params, 'cursor': first['page_cursor']}).json()
    assert same['view_counts'] == first['view_counts'] and same['data'] == first['data']
    assert count.call_args.kwargs['source'] == 'dashboard_events'
    state.update(complete=False, coverage_from=datetime.now(timezone.utc))
    raw = api.get('/api/logs', params=params).json()
    assert count.call_args.kwargs['source'] == 'logs'
    assert raw['view_counts'] == {'total': 5, 'hidden': 1, 'visible': 4}
    state.update(complete=True)
    for extra in ({'search': 'ordinary'}, {'filter_rules': json.dumps([
            {'field': 'src_device', 'operator': 'missing'}])},
            {'exclude_groups': json.dumps([{'conditions': [
                {'field': 'search', 'operator': 'include', 'value': 'ordinary'}]}])}):
        response = api.get('/api/logs', params={**params, **extra})
        assert response.status_code == 200, response.text
        assert count.call_args.kwargs['source'] == 'logs'


@pytest.mark.parametrize('reverse', [False, True])
def test_inventory_recency_ties_match_page_and_single_lookup(pg_api, reverse):
    api, logs, conn = pg_api
    names = [('Zulu', None), ('Beta', None), (None, 'Alpha')]
    if reverse:
        names.reverse()
    with conn.cursor() as cur:
        cur.executemany("""INSERT INTO unifi_clients(ip,last_seen,device_name,hostname)
            VALUES ('192.0.2.1',now(),%s,%s)""", names)
        cur.executemany("""INSERT INTO unifi_devices(ip,updated_at,device_name,model)
            VALUES ('192.0.2.2',NULL,%s,%s)""", names)
        cur.execute("""INSERT INTO logs(timestamp,src_ip,dst_ip)
            VALUES (now(),'192.0.2.1','192.0.2.2')""")
        cur.execute(f"""SELECT {logs._source_device_name_select('l')},
                               {logs.device_name_coalesce('c2', 'd2')}
            FROM logs l
            {logs.device_name_client_lateral('l.src_ip', 'c1')}
            {logs.device_name_client_lateral('l.dst_ip', 'c2')}
            {logs.device_name_device_lateral('l.src_ip', 'd1')}
            {logs.device_name_device_lateral('l.dst_ip', 'd2')}""")
        expected = cur.fetchone()
    conn.commit()
    assert expected == ('Beta', 'Beta')
    row = api.get('/api/logs?count_mode=none&pagination=cursor').json()['data'][0]
    assert (row['src_device_name'], row['dst_device_name']) == expected
