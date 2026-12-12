"""Tests for routes/stats.py — /api/stats/overview, /api/stats/charts, /api/stats/tables.

Critical: deps.py creates DB connections at import time.
We must mock the deps module BEFORE importing api.py.
"""

import csv
import io
import sys
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture
def client(monkeypatch):
    """Create a FastAPI TestClient with mocked deps module."""
    for mod_name in list(sys.modules):
        if mod_name.startswith('routes'):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    mock_deps = MagicMock()
    mock_deps.get_conn = MagicMock()
    mock_deps.put_conn = MagicMock()
    mock_deps.enricher_db = MagicMock()

    monkeypatch.setitem(sys.modules, 'deps', mock_deps)

    mock_db_module = MagicMock()
    mock_db_module.get_config = MagicMock(return_value=None)
    mock_db_module.get_wan_ips_from_config = MagicMock(return_value=[])
    monkeypatch.setitem(sys.modules, 'db', mock_db_module)

    mock_ip_identity = MagicMock()
    mock_ip_identity.load_identity_config = MagicMock(return_value={})
    mock_ip_identity.annotate_ip = MagicMock(return_value=(None, None, None))
    mock_ip_identity.annotate_record = MagicMock()
    monkeypatch.setitem(sys.modules, 'ip_identity', mock_ip_identity)

    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from routes.stats import router

    app = FastAPI()
    app.include_router(router)
    return TestClient(app), mock_deps, mock_db_module


def _mock_cursor_results(mock_deps, results_sequence):
    """Set up a mock connection/cursor that returns results_sequence in order.

    Each entry in results_sequence is either:
    - a dict (fetchone) → returned via fetchone()
    - a list of dicts (fetchall) → returned via fetchall()
    """
    mock_conn = MagicMock()
    mock_cursor = MagicMock()

    call_iter = iter(results_sequence)

    def fetchone_side_effect():
        try:
            val = next(call_iter)
        except StopIteration:
            raise AssertionError("_mock_cursor_results: iterator exhausted — not enough results provided")
        if not isinstance(val, dict):
            raise AssertionError(f"_mock_cursor_results: fetchone() expected dict, got {type(val).__name__}")
        return val

    def fetchall_side_effect():
        try:
            val = next(call_iter)
        except StopIteration:
            raise AssertionError("_mock_cursor_results: iterator exhausted — not enough results provided")
        if not isinstance(val, list):
            raise AssertionError(f"_mock_cursor_results: fetchall() expected list, got {type(val).__name__}")
        return val

    mock_cursor.fetchone = MagicMock(side_effect=fetchone_side_effect)
    mock_cursor.fetchall = MagicMock(side_effect=fetchall_side_effect)
    mock_cursor.execute = MagicMock()

    mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
    mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
    mock_deps.get_conn.return_value = mock_conn
    return mock_conn, mock_cursor


def test_ip_pairs_csv_quotes_text_and_releases_lease_before_download(client, monkeypatch):
    from fastapi.responses import StreamingResponse

    test_client, deps, _ = client
    conn, cursor = _mock_cursor_results(deps, [])
    cursor.description = [('source_ip',), ('service',), ('allow_count',)]
    cursor.__iter__.return_value = [('192.0.2.8', '=Example, "網絡"', i) for i in range(10000)]
    chunks = []

    async def inspect_download(self, send):
        deps.put_conn.assert_called_once_with(conn)
        conn.commit.assert_called_once_with()

        async def track_send(message):
            if message.get('body'):
                chunks.append(len(message['body']))
            await send(message)

        await original(self, track_send)

    original = StreamingResponse.stream_response
    monkeypatch.setattr(StreamingResponse, 'stream_response', inspect_download)
    response = test_client.get('/api/stats/ip-pairs/csv')
    assert response.status_code == 200
    rows = list(csv.DictReader(io.StringIO(response.content.decode('utf-8'))))
    assert len(rows) == 10000 and rows[-1]['allow_count'] == '9999'
    assert rows[0]['service'] == "'=Example, \"網絡\""
    assert 1 < len(chunks) <= 4


class TestStatsOverview:
    def test_overview_returns_expected_keys(self, client):
        test_client, mock_deps, _ = client

        _mock_cursor_results(mock_deps, [[
            {'visible': True, 'log_type': 'firewall', 'direction': 'inbound', 'total': 600, 'allowed': 400, 'blocked': 200, 'threats': 8},
            {'visible': True, 'log_type': 'firewall', 'direction': 'outbound', 'total': 200, 'allowed': 100, 'blocked': 100, 'threats': 2},
            {'visible': True, 'log_type': 'dns', 'direction': 'outbound', 'total': 200, 'allowed': 0, 'blocked': 0, 'threats': 0},
        ]])

        resp = test_client.get('/api/stats/overview?time_range=24h')
        assert resp.status_code == 200
        data = resp.json()
        assert 'charts' not in data
        assert data['total'] == 1000
        assert data['allowed'] == 500
        assert data['blocked'] == 300
        assert data['threats'] == 10
        assert data['by_direction'] == {'inbound': 600, 'outbound': 400}
        assert data['by_type'] == {'firewall': 800, 'dns': 200}
        assert data['time_range'] == '24h'

    def test_overview_default_time_range(self, client):
        test_client, mock_deps, _ = client
        _mock_cursor_results(mock_deps, [[]])

        resp = test_client.get('/api/stats/overview')
        assert resp.status_code == 200
        assert resp.json()['time_range'] == '24h'

    def test_overview_db_failure(self, client):
        test_client, mock_deps, _ = client

        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.execute.side_effect = Exception('DB error')
        mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/stats/overview?time_range=24h')
        assert resp.status_code == 500
        assert 'detail' in resp.json()


class TestStatsCharts:
    @pytest.mark.parametrize('period,bucket', [('1h', '5m'), ('6h', '15m'), ('24h', 'hour'),
                                               ('7d', 'day'), ('90d', 'week'), ('365d', 'month')])
    def test_chart_resolution(self, client, period, bucket):
        test_client, mock_deps, _ = client
        _, cursor = _mock_cursor_results(mock_deps, [[]])
        response = test_client.get('/api/stats/charts', params={'time_range': period})
        assert response.status_code == 200
        assert response.json()['bucket'] == bucket
        assert cursor.execute.call_count == 1
        assert ('date_bin(' in cursor.execute.call_args.args[0]) == bucket.endswith('m')

    def test_charts_returns_expected_keys(self, client):
        test_client, mock_deps, _ = client

        ts = datetime(2026, 3, 20, 12, 0, 0, tzinfo=timezone.utc)
        _mock_cursor_results(mock_deps, [[
            {'period': ts, 'total': 100, 'action_events': 100,
             'allow': 80, 'block': 20, 'redirect': 0},
        ]])

        resp = test_client.get('/api/stats/charts?time_range=24h')
        assert resp.status_code == 200
        data = resp.json()
        assert 'logs_over_time' in data
        assert 'logs_per_hour' in data  # backward-compat alias
        assert 'traffic_by_action' in data
        assert len(data['logs_over_time']) == 1
        assert data['logs_over_time'] == data['logs_per_hour']
        assert data['traffic_by_action'][0]['allow'] == 80
        assert data['traffic_by_action'][0]['block'] == 20

    def test_charts_db_failure(self, client):
        test_client, mock_deps, _ = client

        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.execute.side_effect = Exception('DB error')
        mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/stats/charts?time_range=24h')
        assert resp.status_code == 500
        assert 'detail' in resp.json()


class TestStatsTables:
    def test_tables_returns_expected_keys(self, client):
        test_client, mock_deps, _ = client

        # Two shared aggregation passes, followed by the selective threat list.
        _, cursor = _mock_cursor_results(mock_deps, [
            [{'category': 'top_blocked_countries', 'label': 'US', 'count': 50},
             {'category': 'top_allowed_countries', 'label': 'CN', 'count': 30},
             {'category': 'top_blocked_services', 'label': 'SSH', 'count': 40},
             {'category': 'top_dns', 'label': 'example.test', 'count': 150}],
            [{'category': 'top_blocked_ips', 'ip': '198.51.100.10', 'count': 100,
              'country': 'US', 'asn': 'AS1234', 'threat_score': 90},
             {'category': 'top_blocked_internal_ips', 'ip': '10.20.0.10', 'count': 50,
              'device_name': 'Example workstation'},
             {'category': 'top_allowed_destinations', 'ip': '203.0.113.20', 'count': 200,
              'country': 'US', 'asn': 'Example ASN'},
             {'category': 'top_active_internal_ips', 'ip': '10.20.0.20', 'count': 300,
              'device_name': 'Example server'}],
            [{'ip': '198.51.100.20', 'count': 25, 'country': 'RU', 'asn': 'AS5678',
              'city': 'Moscow', 'rdns': None, 'threat_score': 95,
              'threat_categories': None, 'last_seen': datetime(2026, 3, 20, tzinfo=timezone.utc)}],
        ])

        resp = test_client.get('/api/stats/tables?time_range=7d')
        assert resp.status_code == 200
        assert 'REPEATABLE READ, READ ONLY' in cursor.execute.call_args_list[0].args[0]
        data = resp.json()

        expected_keys = [
            'top_blocked_countries', 'top_blocked_ips', 'top_blocked_internal_ips',
            'top_threat_ips', 'top_blocked_services', 'top_allowed_destinations',
            'top_allowed_countries', 'top_allowed_services', 'top_active_internal_ips',
            'top_dns',
        ]
        for key in expected_keys:
            assert key in data, f"Missing key: {key}"

        assert data['top_blocked_countries'] == [{'country': 'US', 'count': 50}]
        assert data['top_allowed_countries'] == [{'country': 'CN', 'count': 30}]
        assert data['top_blocked_ips'][0]['ip'] == '198.51.100.10'
        assert data['top_dns'][0]['dns_query'] == 'example.test'

    def test_tables_db_failure(self, client):
        test_client, mock_deps, _ = client

        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.execute.side_effect = Exception('DB error')
        mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/stats/tables?time_range=24h')
        assert resp.status_code == 500
        body = resp.json()
        assert 'detail' in body


@pytest.mark.parametrize('tier', ['overview', 'charts'])
def test_bounds_reuse_exact_database_cutoff(client, tier):
    test_client, mock_deps, _ = client
    _, cursor = _mock_cursor_results(mock_deps, [[], []])
    url = f'/api/stats/{tier}'
    ordinary = test_client.get(url).json()
    assert 'time_from' not in ordinary
    opted_in = test_client.get(url, params={'bounds': True}).json()
    assert datetime.fromisoformat(opted_in.pop('time_from')) == cursor.execute.call_args.args[1][0]
    assert opted_in == ordinary
    assert cursor.execute.call_count == 2


@pytest.mark.parametrize('window, start, exclusive', [
    ('7d', '2024-02-29', '2024-03-01'),
    ('90d', '2024-02-26', '2024-03-04'),
    ('365d', '2024-02-01', '2024-03-01'),
    ('365d', '2024-12-01', '2025-01-01'),
])
def test_utc_period_ends_without_extra_query(client, window, start, exclusive):
    test_client, mock_deps, _ = client
    begin = datetime.fromisoformat(start).replace(tzinfo=timezone.utc)
    end = datetime.fromisoformat(exclusive).replace(tzinfo=timezone.utc)
    row = dict(period=begin, total=10, action_events=0)
    _, cursor = _mock_cursor_results(mock_deps, [[row], [row]])
    cursor.connection.get_parameter_status.return_value = 'UTC'
    url = f'/api/stats/charts?time_range={window}'
    ordinary = test_client.get(url).json()
    assert 'period_ends' not in ordinary
    opted_in = test_client.get(url + '&bounds=true').json()
    assert opted_in['period_ends'] == {ordinary['logs_over_time'][0]['period']: end.isoformat()}
    assert cursor.execute.call_count == 2


def test_local_period_ends_honor_database_timezone(client):
    test_client, mock_deps, _ = client
    begin = datetime.fromisoformat('2024-03-10T00:00:00-05:00')
    end = datetime.fromisoformat('2024-03-11T00:00:00-04:00')
    _, cursor = _mock_cursor_results(mock_deps, [
        [dict(period=begin, total=10, action_events=0)],
        [dict(period=begin.isoformat(), end_at=end)],
        [],
    ])
    cursor.connection.get_parameter_status.return_value = 'America/New_York'
    url = '/api/stats/charts?time_range=7d&bounds=true'
    actual = test_client.get(url).json()
    assert actual['period_ends'] == {begin.isoformat(): end.isoformat()}
    sql, args = cursor.execute.call_args.args
    assert 'unnest(' in sql and 'FROM logs' not in sql
    assert args == ['day', '1 day', [begin.isoformat()]]
    assert test_client.get(url).json()['period_ends'] == {}
    assert cursor.execute.call_count == 3


@pytest.mark.parametrize('bounds', [True, False])
def test_combined_overview_matches_standalone_chart_contract(client, monkeypatch, bounds):
    test_client, deps, _ = client
    begin = datetime(2026, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(sys.modules['routes.stats'], 'parse_time_range', lambda _: begin)
    summary = [dict(visible=True, log_type='system', direction=None, total=1,
                    allowed=0, blocked=0, threats=0)]
    series = [dict(period=begin, total=1, action_events=0)]
    paired = [dict(summary[0], period=begin, action_events=0, block=0, redirect=0)]
    _, cursor = _mock_cursor_results(deps, [paired, series])
    cursor.connection.get_parameter_status.return_value = 'UTC'
    params = {'time_range': '7d', 'bounds': bounds}
    combined = test_client.get('/api/stats/overview', params={**params, 'include_charts': True}).json()
    assert cursor.fetchall.call_count == 1
    assert combined['total'] == 1
    assert combined['charts']['traffic_by_action'] == []
    if bounds:
        assert combined['time_from'] == combined['charts']['time_from']
        assert combined['charts']['period_ends'] == {begin.isoformat(): '2026-01-02T00:00:00+00:00'}
    else:
        assert 'time_from' not in combined and 'time_from' not in combined['charts']
        assert 'period_ends' not in combined['charts']
    standalone = test_client.get('/api/stats/charts', params=params).json()
    assert standalone == combined['charts']


def test_failed_chart_rolls_back_entire_combined_overview(client, monkeypatch):
    from psycopg2.errors import QueryCanceled

    test_client, deps, _ = client
    connection, _ = _mock_cursor_results(deps, [[]])
    charts = MagicMock(side_effect=QueryCanceled('Synthetic timeout'))
    monkeypatch.setattr(sys.modules['routes.stats'], 'raw_summary', charts)
    response = test_client.get('/api/stats/overview?include_charts=true')
    assert response.status_code == 500 and response.json() == {'detail': 'Internal server error'}
    charts.assert_called_once()
    connection.commit.assert_not_called()
    connection.rollback.assert_called_once_with()
    deps.put_conn.assert_called_once_with(connection)
