"""Address-based names for routed logs, historical names, and threat grouping."""

import csv
import importlib
import io
import sys
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest


@pytest.fixture
def identity_routes(monkeypatch):
    for name in ('routes.logs', 'routes.stats'):
        monkeypatch.delitem(sys.modules, name, raising=False)
    deps = MagicMock()
    monkeypatch.setitem(sys.modules, 'deps', deps)
    db = MagicMock()
    db.get_config.return_value = None
    db.get_wan_ips_from_config.return_value = []
    monkeypatch.setitem(sys.modules, 'db', db)
    identity = MagicMock()
    identity.annotate_ip.return_value = (None, None, None)
    monkeypatch.setitem(sys.modules, 'ip_identity', identity)
    logs = importlib.import_module('routes.logs')
    stats = importlib.import_module('routes.stats')
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    app = FastAPI()
    app.include_router(logs.router)
    return TestClient(app), logs, stats, deps


def test_log_page_names_use_bounded_ip_joins(identity_routes):
    api, _, _, deps = identity_routes
    cur = deps.get_conn.return_value.cursor.return_value.__enter__.return_value
    cur.fetchone.return_value = {'total': 0}
    cur.fetchall.return_value = []
    response = api.get('/api/logs?time_range=1h')
    assert response.status_code == 200
    sql = cur.execute.call_args.args[0]
    assert 'SELECT src_ip AS ip FROM page' in sql
    assert 'UNION SELECT dst_ip FROM page' in sql
    assert sql.count('ip = ANY(ARRAY(SELECT ip FROM ips))') == 2
    assert sql.count('SELECT DISTINCT ON (ip)') == 2
    assert 'c1.mac = page.mac_address' not in sql
    assert 'd1.mac = page.mac_address' not in sql
    assert 'LATERAL' not in sql
    assert 'bad_device.ip != page.src_ip' in sql
    assert 'bad_client.ip != page.src_ip' in sql


def test_detail_names_use_same_safe_source_resolution(identity_routes):
    _, logs, _, _ = identity_routes
    sql = logs._LOG_DETAIL_SQL
    assert 'WHERE ip = l.src_ip' in sql
    assert 'WHERE ip = l.dst_ip' in sql
    assert 'c1.mac = l.mac_address' not in sql
    assert 'd1.mac = l.mac_address' not in sql
    assert 'THEN NULL ELSE l.src_device_name END' in sql


def test_historical_name_is_fallback_after_ip_name(identity_routes):
    _, logs, _, _ = identity_routes
    sql = logs._source_device_name_select('page')
    assert sql.index('c1.device_name') < sql.index('page.src_device_name')
    assert 'bad_device.ip IS NOT NULL' in sql
    assert 'page.src_device_name IN (bad_device.device_name, bad_device.model)' in sql
    assert 'ELSE page.src_device_name END' in sql


def test_csv_names_use_ip_lookup_without_changing_export_limits(identity_routes):
    api, _, _, deps = identity_routes
    cur = deps.get_conn.return_value.cursor.return_value.__enter__.return_value
    cur.fetchall.return_value = []
    response = api.get('/api/export?time_range=1h&limit=20')
    assert response.status_code == 200
    sql, params = cur.execute.call_args.args
    assert 'WHERE ip = f.src_ip' in sql
    assert 'bad_device.ip != f.src_ip' in sql
    assert params[-1] == 20
    assert deps.get_conn.return_value.cursor.call_args.kwargs['scrollable'] is False
    assert cur.itersize == 1024
    cur.fetchall.assert_not_called()
    assert api.get('/api/export?limit=100001').status_code == 422


def test_chunked_csv_keeps_quoting_unicode_and_identity_badges(identity_routes, monkeypatch):
    import csv_export
    _, logs, _, _ = identity_routes
    columns = ['src_ip', 'dst_ip', 'raw_log', 'src_device_name', 'dst_device_name',
               'src_device_vlan', 'dst_device_vlan', 'src_device_network', 'dst_device_network']
    text = '=Example, "gateway"\n網絡'
    records = [('192.0.2.15', '198.51.100.8', text, None, 'Client')] * 3
    monkeypatch.setattr(csv_export, '_CHUNK_CHARS', 50)
    monkeypatch.setattr(logs, 'annotate_ip', lambda cfg, ip, name:
                        ('Gateway', 7, 'Example VPN') if ip == '192.0.2.15' else (name, None, None))
    chunks = list(csv_export._encode(columns, logs._csv_rows(records, columns, {})))
    assert len(chunks) > 1
    data = b''.join(chunks).decode('utf-8')
    assert data.endswith('\r\n')
    assert list(csv.reader(io.StringIO(data))) == [
        columns, *([['192.0.2.15', '198.51.100.8', "'" + text, 'Gateway',
                     'Client', '7', '', 'Example VPN', '']] * 3)]


def test_csv_cursor_failure_releases_connection_without_partial_success(identity_routes):
    api, _, _, deps = identity_routes
    conn = deps.get_conn.return_value
    cur = conn.cursor.return_value.__enter__.return_value
    cur.__iter__.side_effect = RuntimeError('synthetic cursor failure')
    response = api.get('/api/export')
    assert response.status_code == 500
    assert 'text/csv' not in response.headers['content-type']
    conn.rollback.assert_called_once()
    deps.put_conn.assert_called_once_with(conn)


def test_abandoned_export_stops_before_encoding_the_rest(identity_routes, monkeypatch):
    import csv_export
    api, _, _, deps = identity_routes
    conn = deps.get_conn.return_value
    cursor = conn.cursor.return_value.__enter__.return_value
    work = MagicMock()
    work.disconnected.is_set.return_value = True
    monkeypatch.setattr(csv_export, 'current_work', lambda: work)

    def rows():
        yield (None,) * 40
        pytest.fail('abandoned export kept reading')

    cursor.__iter__.return_value = rows()
    assert api.get('/api/export').status_code == 499
    conn.rollback.assert_called_once()
    deps.put_conn.assert_called_once_with(conn)


def test_threats_join_and_group_the_scored_remote_endpoint(identity_routes):
    _, _, stats, _ = identity_routes
    cur = MagicMock()
    stamp = datetime(2026, 10, 28, tzinfo=timezone.utc)
    cur.fetchall.return_value = [{'ip': '203.0.113.50', 'count': 3, 'last_seen': stamp}]
    rows = stats._query_top_threat_ips(cur, stamp, ['0.0.0.0'])
    sql, params = cur.execute.call_args.args
    assert 'host(s.remote_ip) as ip' in sql.lower()
    assert 'LEFT JOIN ip_threats t ON s.remote_ip=t.ip' in sql
    assert 'GROUP BY remote_ip' in sql
    assert 'host(remote_ip)!=ALL(%s)' in sql
    assert 'LIMIT 10' in sql
    assert sql.index('LIMIT 10') < sql.index('LEFT JOIN ip_threats')
    assert 'src_ip' not in sql
    assert params == [stamp, ['0.0.0.0']]
    assert rows[0]['last_seen'] == stamp.isoformat()


def test_api_exposes_cef_context_without_creating_endpoint_identity(identity_routes):
    _, logs, _, _ = identity_routes
    record = {'event_source': 'unifi_ips', 'src_ip': None, 'dst_ip': None,
              'raw_log': '<14>Jan 01 00:00:00 gateway CEF:0|Ubiquiti|UniFi Network|1|201|Threat|7|'
                         'UNIFIsrcClientAlias=Player UNIFIdstClientAlias=Player app=Media'}
    logs._annotate_logs([record])
    assert record['src_reported_name'] == 'Player'
    assert record['dst_reported_name'] == 'Player'
    assert record['reported_application'] == 'Media'
    assert record['src_ip'] is None and record['dst_ip'] is None
    assert 'src_device_name' not in record and 'dst_device_name' not in record
