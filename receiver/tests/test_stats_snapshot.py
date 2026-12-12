"""Consistent totals, chart buckets and rankings across concurrent writes."""

from datetime import datetime, timedelta, timezone
import json
import sys
from unittest.mock import Mock

from psycopg2 import extensions
import pytest

from tests.test_dashboard_store_postgres import dashboard_store_db
from tests.test_stats_exclusions import load_client


@pytest.mark.parametrize('path', ['/api/stats', '/api/stats/overview'])
@pytest.mark.parametrize('mode', ['disabled', 'ineligible', 'missing', 'projected'])
def test_write_between_dashboard_queries_is_visible_only_on_refresh(
        dashboard_store_db, monkeypatch, path, mode):
    db = dashboard_store_db
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', str(mode != 'disabled'))
    monkeypatch.setenv('DASHBOARD_ANALYTICS_BACKFILL_ENABLED', 'true')
    # Exercise separate SQL statements for both raw and projected tables.
    monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', 'false')
    # Force the bounded raw aggregation to fall back to separate reads.
    monkeypatch.setattr('dashboard_summary._MAX_GROUPS', 0)
    db.execute('''CREATE FUNCTION is_public_inet(addr inet) RETURNS boolean
                  LANGUAGE SQL IMMUTABLE AS $$ SELECT addr IS NOT NULL $$''')
    if mode in ('projected', 'ineligible'):
        db.install()
        db.finish()
    event_time = datetime(2026, 1, 1, 0, 24, 56, tzinfo=timezone.utc)
    db.add(timestamp=event_time)
    reader = db.connect()
    client, deps = load_client(monkeypatch, reader)
    module = sys.modules['routes.stats']
    params = {'time_range': '1h'}
    if path.endswith('overview'):
        params.update(include_charts=True, bounds=True)
    if mode == 'ineligible':
        params['exclude_groups'] = json.dumps([{'conditions': [
            {'field': 'search', 'operator': 'include', 'value': 'Hidden message'}]}])
        db.add(timestamp=event_time, raw_log='Hidden message')

    db.execute("SET statement_timeout = '5s'")  # Bound the writer if locking regresses.
    observed = []
    overview = module._query_overview

    def interleave(cur, *args, **kwargs):
        result = overview(cur, *args, **kwargs)
        cur.execute("""SELECT current_setting('transaction_isolation') AS isolation,
                              current_setting('transaction_read_only') AS read_only,
                              current_setting('statement_timeout') AS timeout""")
        observed.append((kwargs['source'], dict(cur.fetchone())))
        if len(observed) == 1:
            # A different connection commits while the reader still has the
            # charts (and, on /stats, the rankings) left to query.
            db.add(timestamp=event_time, rule_action='block', service_name='New service')
        return result

    monkeypatch.setattr(module, '_query_overview', interleave)
    for count in (1, 2):
        with reader.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout = '5s'")
            cur.execute("SET LOCAL TIME ZONE 'UTC'")
        response = client.get(path, params=params)
        assert response.status_code == 200, response.text
        deps.put_conn.assert_called_with(reader)
        assert reader.info.transaction_status == extensions.TRANSACTION_STATUS_IDLE
        result = response.json()
        if path.endswith('overview'):
            charts = result['charts']
            assert result['time_from'] == charts['time_from']
            assert charts['bucket'] == '5m'
            assert datetime.fromisoformat(charts['logs_over_time'][0]['period']).minute == 20
            assert 'top_blocked_services' not in result
        else:
            charts = result
            assert 'charts' not in result and 'bucket' not in result
            assert datetime.fromisoformat(charts['logs_over_time'][0]['period']).minute == 0
            assert result['top_blocked_services'] == (
                [] if count == 1 else [{'service_name': 'New service', 'count': 1}])
        assert result['total'] == result['by_type']['firewall'] == count
        assert result['blocked'] == count - 1
        assert result['view_counts']['hidden'] == int(mode == 'ineligible')
        assert sum(row['count'] for row in charts['logs_over_time']) == count
        assert sum(row['block'] for row in charts['traffic_by_action']) == count - 1
        assert charts['logs_per_hour'] == charts['logs_over_time']
        assert observed[-1] == ('dashboard_events' if mode == 'projected' else 'logs',
                               {'isolation': 'repeatable read', 'read_only': 'on', 'timeout': '5s'})
        with reader, reader.cursor() as cur:
            cur.execute("""SELECT current_setting('transaction_isolation') =
                                  current_setting('default_transaction_isolation'),
                                  current_setting('transaction_read_only') = 'off'""")
            assert cur.fetchone() == (True, True)


def test_combined_overview_uses_one_incremental_summary(dashboard_store_db, monkeypatch):
    db = dashboard_store_db
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', 'true')
    monkeypatch.setenv('DASHBOARD_ANALYTICS_BACKFILL_ENABLED', 'true')
    monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', 'true')
    db.install()
    db.finish()
    cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    event_time = cutoff + timedelta(minutes=25)
    db.add(timestamp=event_time)
    client, _ = load_client(monkeypatch, db.connect())
    module = sys.modules['routes.stats']
    monkeypatch.setattr(module, 'parse_time_range', lambda _: cutoff)
    shared = Mock(wraps=module.incremental_summary)
    monkeypatch.setattr(module, 'incremental_summary', shared)
    for name in ('_query_dashboard_tables', '_query_overview', '_query_timeseries'):
        monkeypatch.setattr(module, name, Mock(side_effect=AssertionError('unexpected scan')))

    for expected in (1, 1, 2):
        if expected == 2:
            db.add(timestamp=event_time, rule_action='block')
        shared.reset_mock()
        response = client.get('/api/stats/overview?time_range=1h&bounds=true&include_charts=true')
        assert response.status_code == 200
        shared.assert_called_once()
        result = response.json()
        assert result['charts']['time_from'] == result['time_from'] == cutoff.isoformat()
        assert result['charts']['bucket'] == '5m'
        assert result['total'] == sum(row['count'] for row in result['charts']['logs_over_time']) == expected
