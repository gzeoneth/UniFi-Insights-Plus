"""Tests for routes/health.py — /api/health endpoint.

Critical: deps.py creates DB connections at import time.
We must mock the deps module BEFORE importing api.py.
"""

import sys
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest


def test_analytics_progress_is_allowlisted_and_does_not_scan_events(client, monkeypatch):
    import dashboard_store
    from routes.health import dashboard_analytics_status
    monkeypatch.setattr(dashboard_store, 'enabled', lambda: True)
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    state = dict(status='backfill', healthy=True, complete=False, rows_scanned=123,
                 coverage_from=stamp, updated_at=stamp, last_error=None,
                 initial_max_id=900, epoch=4)
    snapshot = MagicMock(return_value=state)
    monkeypatch.setattr(dashboard_store, 'snapshot_state', snapshot)
    conn = MagicMock()
    actual = dashboard_analytics_status(conn)
    assert actual['rows_backfilled'] == 123
    assert actual['coverage_from'] == '2026-01-01T00:00:00+00:00'
    assert actual['healthy'] is True and actual['complete'] is False
    assert 'initial_max_id' not in actual and 'epoch' not in actual
    snapshot.assert_called_once()
    conn.commit.assert_called_once()


def test_analytics_failure_does_not_hide_other_health(client, monkeypatch):
    import dashboard_store
    from routes.health import dashboard_analytics_status
    monkeypatch.setattr(dashboard_store, 'enabled', lambda: True)
    monkeypatch.setattr(dashboard_store, 'snapshot_state', MagicMock(side_effect=RuntimeError('unavailable')))
    conn = MagicMock()
    actual = dashboard_analytics_status(conn)
    assert actual['status'] == 'unavailable' and actual['healthy'] is False
    conn.rollback.assert_called_once()


@pytest.mark.parametrize('copy_enabled', [False, True])
def test_analytics_health_reports_copy_control_without_changing_coverage(client, monkeypatch, copy_enabled):
    import dashboard_store
    from routes.health import dashboard_analytics_status
    monkeypatch.setattr(dashboard_store, 'enabled', lambda: True)
    monkeypatch.setattr(dashboard_store, 'backfill_enabled', lambda: copy_enabled)
    stamp = datetime(2026, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(dashboard_store, 'snapshot_state', lambda _cur: dict(
        status='backfill', healthy=True, complete=False, coverage_from=stamp,
        updated_at=stamp, rows_scanned=123, last_error=None))
    result = dashboard_analytics_status(MagicMock())
    assert result['backfill_enabled'] is copy_enabled
    assert result['enabled'] is True and result['healthy'] is True
    assert result['coverage_from'] == stamp.isoformat()
    assert result['rows_backfilled'] == 123


@pytest.mark.parametrize('error', ['LockNotAvailable', 'nonfinite_timestamp', 'x' * 81,
                                  'connection string with private content'])
def test_analytics_health_exposes_only_bounded_error_codes(client, monkeypatch, error):
    import dashboard_store
    from routes.health import dashboard_analytics_status
    monkeypatch.setattr(dashboard_store, 'enabled', lambda: True)
    monkeypatch.setattr(dashboard_store, 'snapshot_state', lambda _cur: dict(
        status='backfill', healthy=True, complete=False, last_error=error))
    actual = dashboard_analytics_status(MagicMock())
    assert actual['last_error'] == (error if error in ('LockNotAvailable', 'nonfinite_timestamp') else None)


@pytest.fixture
def client(monkeypatch, tmp_path):
    """Create a FastAPI TestClient with mocked deps module.

    This fixture patches deps.py's import-time side effects so that
    importing api.py does not attempt real DB connections.
    Reusable pattern for all route tests (Phase 3).
    """
    import enrichment
    monkeypatch.setenv('INGEST_STATUS_PATH', str(tmp_path / 'receiver.json'))
    monkeypatch.setattr(enrichment, 'open', MagicMock(side_effect=FileNotFoundError), raising=False)
    # Remove cached route modules so each test gets a fresh import
    for mod_name in list(sys.modules):
        if mod_name.startswith('routes'):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    # Create a fake deps module to prevent import-time DB connection
    mock_deps = MagicMock()
    mock_deps.APP_VERSION = '3.1.0-test'
    mock_deps.get_conn = MagicMock()
    mock_deps.put_conn = MagicMock()
    mock_deps.enricher_db = MagicMock()
    mock_deps.abuseipdb = MagicMock()
    mock_deps.unifi_api = MagicMock()

    # Patch deps in sys.modules before any route imports
    monkeypatch.setitem(sys.modules, 'deps', mock_deps)

    # Keep the real catalog-estimate helper (it only drives the cursor) so
    # the health test exercises its fetchone() handling.
    from db import read_health_snapshot, Database

    # Also need to patch db module to avoid psycopg2 import issues
    mock_db_module = MagicMock()
    mock_db_module.read_health_snapshot = read_health_snapshot
    mock_db_module.get_config = MagicMock(return_value=None)
    mock_db_module.is_external_db = MagicMock(return_value=False)
    mock_db_module.Database = Database
    monkeypatch.setitem(sys.modules, 'db', mock_db_module)

    # Now we can safely import and create the test client
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from routes.health import router

    app = FastAPI()
    app.include_router(router)
    return TestClient(app), mock_deps, mock_db_module


class TestHealthEndpoint:
    def test_health_ok(self, client, monkeypatch):
        monkeypatch.delenv('RETENTION_DAYS', raising=False)
        test_client, mock_deps, _mock_db = client

        # Mock the DB cursor to return log stats
        # Summary fields share one snapshot, with an optional storage read.
        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        oldest = datetime(2026, 1, 1, tzinfo=timezone.utc)
        latest = datetime(2026, 3, 5, tzinfo=timezone.utc)
        mock_cursor.fetchone.side_effect = [
            (1000, oldest, latest, {}),
            (1024 * 1024,),     # pg_database_size
        ]
        mock_conn.cursor.return_value.__enter__ = MagicMock(return_value=mock_cursor)
        mock_conn.cursor.return_value.__exit__ = MagicMock(return_value=False)
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/health')
        assert resp.status_code == 200
        data = resp.json()
        assert data['status'] == 'ok'
        assert data['version'] == '3.1.0-test'
        assert data['total_logs'] == 1000
        assert data['oldest_log_at'] == '2026-01-01T00:00:00+00:00'
        assert data['retention_days'] == 60  # default

    def test_health_db_failure(self, client):
        test_client, mock_deps, _mock_db = client

        mock_conn = MagicMock()
        mock_conn.cursor.side_effect = Exception('DB down')
        mock_deps.get_conn.return_value = mock_conn

        resp = test_client.get('/api/health')
        assert resp.status_code == 503
        assert resp.json()['detail'] == 'Service unavailable'


def test_summary_stays_current_with_one_query_per_poll(client, monkeypatch):
    from routes import health
    test_client, deps, db = client
    monkeypatch.setenv('RETENTION_DAYS', '5')
    conn = deps.get_conn.return_value
    cursor = conn.cursor.return_value.__enter__.return_value
    latest = datetime(2026, 1, 2, tzinfo=timezone.utc)
    cursor.fetchone.side_effect = [(0, None, None, None), (30, latest, latest, {'retention_days': 21})]
    analytics = MagicMock()
    monkeypatch.setattr(health, 'dashboard_analytics_status', analytics)

    def read_snapshot():
        deps.put_conn.assert_called_with(conn)
        return dict(status='fresh', state='ready', stats={'received': 3}, timings={},
                    writes={'rollup_enabled': True, 'commit_count': 1},
                    providers={'geoip': {'status': 'ready'}}, collection={'state': 'ok'})

    monkeypatch.setattr(health, 'read_ingest_health', read_snapshot)
    monkeypatch.setattr(health, 'get_abuseipdb_stats', lambda settings: None)
    first = test_client.get('/api/health?summary=true').json()
    second = test_client.get('/api/health?summary=true').json()
    assert first['retention_days'] == 5 and first['latest_log'] is None
    assert second['retention_days'] == 21 and second['latest_log'] == latest.isoformat()
    assert second['total_logs'] == 30 and second['total_logs_is_estimate']
    assert second['providers']['geoip']['status'] == 'ready'
    assert second['ingestion']['stats'] == {'received': 3}
    assert second['ingestion']['writes'] == {'rollup_enabled': True}
    assert 'timings' not in second['ingestion']
    assert 'storage' not in second and 'dashboard_analytics' not in second
    assert cursor.execute.call_count == deps.put_conn.call_count == 2
    sql = cursor.execute.call_args.args[0]
    assert 'COUNT(' not in sql and 'pg_database_size' not in sql
    assert not deps.enricher_db.mock_calls
    analytics.assert_not_called()
    db.is_external_db.assert_not_called()


def test_full_health_retains_diagnostics_and_minimizes_quota_fields(client, monkeypatch):
    from routes import health
    test_client, deps, db = client
    conn = deps.get_conn.return_value
    cursor = conn.cursor.return_value.__enter__.return_value
    quota = dict(limit=1000, remaining=900, reset_at='1767225600', updated_at='2026-01-01T01:00:00Z', internal='example')
    cursor.fetchone.side_effect = [(1, None, None, dict(abuseipdb_rate_limit=quota)), PermissionError()]
    db.is_external_db.return_value = True
    monkeypatch.setattr(health, 'get_abuseipdb_stats', lambda cfg: cfg.get_config('abuseipdb_rate_limit'))
    monkeypatch.setattr(health, 'dashboard_analytics_status', lambda _: {'status': 'disabled'})
    data = test_client.get('/api/health').json()
    assert data['abuseipdb'] == dict(limit=1000, remaining=900, reset_at='1767225600', updated_at='2026-01-01T01:00:00Z')
    assert data['storage'] == {}
    assert data['dashboard_analytics'] == {'status': 'disabled'}
    conn.rollback.assert_called_once()
    deps.put_conn.assert_called_once_with(conn)


def test_summary_failure_does_not_include_driver_message(client, caplog):
    test_client, deps, _ = client
    deps.get_conn.side_effect = RuntimeError('example driver detail')
    response = test_client.get('/api/health?summary=true')
    assert response.status_code == 503
    assert response.json() == {'detail': 'Service unavailable'}
    assert 'example driver detail' not in caplog.text
    deps.put_conn.assert_not_called()
