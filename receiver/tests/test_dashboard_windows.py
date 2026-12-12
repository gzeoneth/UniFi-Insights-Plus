"""Exact reuse must survive changes on either side of a rolling time window."""

from datetime import datetime, timedelta, timezone

from psycopg2.extras import RealDictCursor
import pytest

from dashboard_queries import overview_query, overview_result, series_query, series_result
from dashboard_source import choose_dashboard_source
from dashboard_summary import incremental_summary
import dashboard_windows as windows
from field_filters import append_exclusions
from tests.test_dashboard_store_postgres import dashboard_store_db


@pytest.fixture
def history(dashboard_store_db, monkeypatch):
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', 'true')
    monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', 'true')
    db = dashboard_store_db
    db.install()
    db.finish()
    # Anchor first in the current quarter so a wall clock boundary cannot
    # place the test's leading partial slice outside the requested interval.
    end = windows._floor(datetime.now(timezone.utc))
    cutoff = end - timedelta(hours=2) + timedelta(seconds=10)
    db.add(timestamp=cutoff - timedelta(microseconds=1))
    db.add(timestamp=cutoff, direction=None, rule_action=None)
    db.add(timestamp=end - timedelta(minutes=105), log_type='dns', rule_action='block')
    db.add(timestamp=end - timedelta(minutes=61), rule_action='unknown')
    db.add(timestamp=end - timedelta(minutes=60), event_source='unifi_ips', threat_score=80)
    db.add(timestamp=end - timedelta(microseconds=1), rule_action='redirect')
    db.add(timestamp=end, rule_action='block')
    db.add(timestamp=end + timedelta(hours=1), rule_action='block')
    return db, cutoff, end


PROFILE = [{'conditions': [{'field': 'rule_name_exact', 'operator': 'include',
                             'value': 'Example rule'}]}]


def check(connection, cutoff, exclusions=None, bucket='hour'):
    with connection.cursor(cursor_factory=RealDictCursor) as cur:
        source, scope = choose_dashboard_source(cur, cutoff, exclusions)
        assert source == 'dashboard_events'
        window = windows.window_for(cur, cutoff, scope, source=source)
        assert window is not None
        actual = incremental_summary(cur, cutoff, bucket, scope, source)
        raw_scope = append_exclusions('timestamp >= %s', [cutoff], exclusions)
        cur.execute(*overview_query(cutoff, raw_scope))
        summary = overview_result(cur.fetchall())
        cur.execute(*series_query(bucket, raw_scope))
        series = series_result(cur.fetchall())
        assert actual == (summary, series)
        assert window.lookup('summary:' + bucket)
        return window, actual


@pytest.mark.parametrize('bucket', ['5m', '15m', 'hour', 'day'])
@pytest.mark.parametrize('exclusions', [None, PROFILE])
def test_group_counts_include_only_visible_chart_rows(history, bucket, exclusions):
    db, cutoff, end = history
    conn = db.connect()
    with conn:
        original, first = check(conn, cutoff, exclusions, bucket)
    with conn:
        repeat, second = check(conn, cutoff, exclusions, bucket)
    assert first == second and original.key == repeat.key
    # Moving the start of the leading slice only changes the edge query.
    with conn:
        shifted, changed = check(conn, cutoff + timedelta(seconds=1), exclusions, bucket)
    assert shifted.key == original.key
    assert changed[0]['view_counts']['total'] == first[0]['view_counts']['total'] - 1
    assert changed[0]['view_counts']['total'] == 6


def test_old_snapshot_and_late_changes_never_mix(history):
    db, cutoff, end = history
    conn = db.connect()
    with conn:
        first, expected = check(conn, cutoff, PROFILE)
        ident = db.add(timestamp=end - timedelta(minutes=57), threat_score=95,
                       ips_signature_id='synthetic')
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Reuse inside the original transaction, including its old versions.
            from dashboard_source import projection_scope
            scope = projection_scope(cutoff, PROFILE)
            assert incremental_summary(cur, cutoff, 'hour', scope, 'dashboard_events') == expected
    with conn:
        later, changed = check(conn, cutoff, PROFILE)
    assert first.key != later.key
    assert changed[0]['threats'] == expected[0]['threats'] + 1
    db.execute("UPDATE logs SET timestamp=%s WHERE id=%s", (end, ident))
    with conn:
        shifted, moved = check(conn, cutoff, PROFILE)
    assert later.key != shifted.key
    assert moved[0] == changed[0]
    db.execute("UPDATE logs SET timestamp=%s, threat_score=0 WHERE id=%s",
               (end - timedelta(hours=1), ident))
    with conn:
        returned, _ = check(conn, cutoff, PROFILE)
    assert returned.key != shifted.key
    db.execute("DELETE FROM logs WHERE id=%s", (ident,))
    with conn:
        deleted, restored = check(conn, cutoff, PROFILE)
    assert returned.key != deleted.key
    assert restored == expected


def test_live_edge_and_rollback_keep_history_reusable(history):
    db, cutoff, end = history
    conn = db.connect()
    with conn:
        before, first = check(conn, cutoff)
    db.add(timestamp=end + timedelta(hours=1))
    writer = db.connect()
    with writer.cursor() as cur:
        cur.execute('UPDATE logs SET threat_score=90')
    writer.rollback()
    with conn:
        after, second = check(conn, cutoff)
    assert after.key == before.key
    assert second[0]['total'] == first[0]['total'] + 1
    assert second[0]['threats'] == first[0]['threats']
    with conn:
        filtered, _ = check(conn, cutoff, PROFILE)
    assert filtered.key != after.key


def test_independent_writers_commit_out_of_order(history):
    db, cutoff, end = history
    conn, writer, second = db.connect(), db.connect(), db.connect()
    with conn:
        first, a = check(conn, cutoff)
    with writer.cursor() as cur:
        cur.execute("INSERT INTO logs(timestamp,log_type,raw_log) VALUES (%s,'dns','example')",
                    [end - timedelta(minutes=43)])
    # A concurrent writer in the same bucket must not wait on the first.
    with second, second.cursor() as cur:
        cur.execute("SET LOCAL lock_timeout='1s'")
        cur.execute("INSERT INTO logs(timestamp,log_type,raw_log) VALUES (%s,'dns','other')",
                    [end - timedelta(minutes=44)])
    with conn:
        interim, b = check(conn, cutoff)
    writer.commit()
    with conn:
        last, c = check(conn, cutoff)
    assert len({first.key, interim.key, last.key}) == 3
    assert c[0]['total'] == b[0]['total'] + 1 == a[0]['total'] + 2


def test_missing_or_disabled_tracking_bypasses_cache(history, monkeypatch):
    db, cutoff, _ = history
    conn = db.connect()
    with conn:
        before, _ = check(conn, cutoff)
    db.execute('ALTER TABLE dashboard_events DISABLE TRIGGER dashboard_window_insert')
    with conn, conn.cursor() as cur:
        source, scope = choose_dashboard_source(cur, cutoff, None)
        assert windows.window_for(cur, cutoff, scope, source=source) is None
    db.install()
    with conn:
        after, _ = check(conn, cutoff)
    assert before.key != after.key
    monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', 'false')
    db.install()
    with conn, conn.cursor() as cur:
        source, scope = choose_dashboard_source(cur, cutoff, None)
        assert source == 'dashboard_events'
        assert windows.window_for(cur, cutoff, scope, source=source) is None
    monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', 'true')
    db.execute('DROP TABLE dashboard_window_versions')
    with conn, conn.cursor() as cur:
        source, scope = choose_dashboard_source(cur, cutoff, None)
        assert windows.window_for(cur, cutoff, scope, source=source) is None
        cur.execute('SELECT count(*) FROM dashboard_events')
        assert cur.fetchone()[0] == 8


def test_bounds_and_memory_caps(history, monkeypatch):
    db, cutoff, _ = history
    conn = db.connect()
    with conn, conn.cursor() as cur:
        assert windows.window_for(cur, cutoff, None, source='dashboard_events') is None
    with conn:
        w, _ = check(conn, cutoff)
    monkeypatch.setattr(windows, '_cache', windows.OrderedDict())
    monkeypatch.setattr(windows, '_size', 0)
    monkeypatch.setattr(windows, '_MAX_BYTES', 8)
    monkeypatch.setattr(windows, '_MAX_VALUE', 6)
    w.remember('one', b'123456')
    w.remember('two', 'abc')
    w.remember('too-big', b'1234567')
    assert w.lookup('one') is None
    assert w.lookup('two') == 'abc'
    assert w.lookup('too-big') is False
    assert windows._size == 3


def test_shadow_table_cannot_validate_or_prune_a_different_schema(history):
    db, cutoff, _ = history
    conn = db.connect()
    with conn, conn.cursor() as cur:
        cur.execute('CREATE TEMP TABLE dashboard_window_versions (bucket timestamptz, revision bigint)')
        cur.execute("INSERT INTO dashboard_window_versions VALUES (now()-interval '12 days',1)")
        windows.prune(cur)
        cur.execute('SELECT count(*) FROM dashboard_window_versions')
        assert cur.fetchone()[0] == 1
    with conn, conn.cursor() as cur:
        source, scope = choose_dashboard_source(cur, cutoff, None)
        assert source == 'dashboard_events'
        assert windows.window_for(cur, cutoff, scope, source=source) is None


def test_pruning_and_summary_overflow_fall_back_without_losing_counts(history, monkeypatch):
    db, cutoff, _ = history
    db.add(timestamp=cutoff - timedelta(days=9))
    conn = db.connect()
    with conn, conn.cursor() as cur:
        windows.prune(cur)
        cur.execute('SELECT min(bucket) >= now() - interval \'8 days\' FROM dashboard_window_versions')
        assert cur.fetchone()[0]
    monkeypatch.setattr('dashboard_summary._MAX_GROUPS', 1)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        source, scope = choose_dashboard_source(cur, cutoff, None)
        assert incremental_summary(cur, cutoff, 'hour', scope, source) is None
        cur.execute(*overview_query(cutoff, source=source))
        assert overview_result(cur.fetchall())['total'] == 7


def test_unrelated_table_survives_opt_out_and_reenable(dashboard_store_db, monkeypatch):
    db = dashboard_store_db
    db.execute('CREATE TABLE dashboard_window_versions (unrelated text)')
    db.execute("INSERT INTO dashboard_window_versions VALUES ('keep')")
    for value in ('false', 'true'):
        monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', value)
        db.install()
        db.finish()
        with db.connect() as conn, conn.cursor() as cur:
            windows.prune(cur)
            cur.execute('SELECT unrelated FROM dashboard_window_versions')
            assert cur.fetchall() == [('keep',)]
        assert db.state()['healthy']


def test_standby_worker_does_not_reinstall_or_invalidate(history, monkeypatch):
    import dashboard_store as store
    from unittest.mock import Mock

    db, _, _ = history
    assert db.execute('SELECT pg_try_advisory_lock(%s,%s)', store.WORKER_LOCK) == [(True,)]
    stop = Mock()
    stop.is_set.side_effect = [False, True]
    setup = Mock()
    monkeypatch.setattr(store, 'ensure_dashboard_store', setup)
    store.run_dashboard_store_worker(db.params, stop)
    setup.assert_not_called()
    stop.wait.assert_called_once_with(5)


def test_local_date_boundaries_and_keys_are_session_specific(history):
    db, cutoff, _ = history
    reader = db.connect()
    with reader:
        utc, _ = check(reader, cutoff, bucket='day')
    with reader.cursor() as cur:
        cur.execute("SET TIME ZONE 'Asia/Kathmandu'")
    reader.commit()
    with reader:
        local, _ = check(reader, cutoff, bucket='day')
    assert utc.utc and not local.utc and utc.key != local.key
    with reader:
        reused, _ = check(reader, cutoff, bucket='day')
    assert reused.key == local.key


def test_committed_truncate_replaces_aggregate_generation(history):
    db, cutoff, end = history
    reader = db.connect()
    with reader:
        previous, _ = check(reader, cutoff)
    db.execute('TRUNCATE logs RESTART IDENTITY')
    db.finish()
    db.add(timestamp=end - timedelta(minutes=30), threat_score=99)
    with reader:
        fresh, (overview, _) = check(reader, cutoff)
    assert previous.key != fresh.key
    assert overview['total'] == overview['threats'] == 1


def test_planner_statistics_and_trigger_opt_out_preserve_coverage(history, monkeypatch):
    db, cutoff, end = history
    assert db.execute("""SELECT count(*) FROM pg_statistic_ext
                         WHERE stxrelid='dashboard_events'::regclass""") == [(4,)]
    before = db.state()
    monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', 'false')
    db.install()
    assert db.state()['epoch'] == before['epoch']
    assert db.execute("""SELECT count(*) FROM pg_trigger
                         WHERE tgrelid='dashboard_events'::regclass AND NOT tgisinternal""") == [(0,)]
    db.add(timestamp=end - timedelta(minutes=30))
    monkeypatch.setenv('DASHBOARD_WINDOWS_ENABLED', 'true')
    db.install()
    assert db.state()['epoch'] == before['epoch']
    with db.connect() as reader:
        _, (overview, _) = check(reader, cutoff)
    assert overview['total'] == 8
