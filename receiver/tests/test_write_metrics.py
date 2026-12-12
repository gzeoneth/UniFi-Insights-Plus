"""Receiver policy, accounting, replay and transaction measurements."""

from contextlib import contextmanager
from unittest.mock import MagicMock

import psycopg2
import pytest

from db import Database, InsertResult
from event_rollup import EventRollup
from tests.test_dashboard_store_postgres import dashboard_store_db
from tests.test_event_rollup import event, RULE
from tests.test_ingest_queue import receiver
from write_metrics import DeliveryWindow, WriteMetrics


def test_write_samples_exclude_retries_and_weight_by_inserted_rows():
    metrics = WriteMetrics()
    metrics.record(InsertResult(retryable=[{}]))
    assert metrics.snapshot()['commit_count'] == 0
    assert metrics.snapshot()['commit_mean_ms'] is None
    assert metrics.snapshot()['wal_bytes_per_row'] is None
    metrics.record(InsertResult(inserted=2, commit_ms=10, wal_bytes=1000))
    metrics.record(InsertResult(inserted=10, commit_ms=50))
    metrics.record(InsertResult(inserted=3, commit_ms=0, wal_bytes=1000))
    assert metrics.snapshot() == {
        'commit_count': 3, 'commit_last_ms': 0, 'commit_max_ms': 50,
        'commit_mean_ms': 20, 'wal_rows': 5, 'wal_bytes_per_row': 400,
    }


@pytest.mark.parametrize('base,extended', [(0.1, 0.15), (2, 3), (4.5, 5), (5, 5)])
def test_pressure_hysteresis_and_bounds(base, extended, monkeypatch):
    window = DeliveryWindow()
    for i in range(3):
        window.observe(250, partial=True, failed=False)
        assert window.interval(base) == pytest.approx(extended if i == 2 else base)
    for i in range(4):
        window.observe(99, partial=True, failed=False)
        assert window.interval(base) == pytest.approx(base if i == 3 else extended)
    monkeypatch.setenv('INGEST_ADAPTIVE_DELIVERY', 'off')
    fixed = DeliveryWindow()
    for _ in range(10):
        fixed.observe(600, partial=True, failed=False)
    assert fixed.interval(base) == base


@pytest.mark.parametrize('partial,failed', [(False, False), (True, True)])
def test_full_batch_or_failure_resets_long_hold(partial, failed):
    window = DeliveryWindow()
    for _ in range(3):
        window.observe(300, partial=True, failed=False)
    assert window.interval(2) == 3
    window.observe(300, partial=partial, failed=failed)
    assert window.interval(2) == 2


def test_capacity_drops_original_events_and_never_holds_full_spool(receiver):
    receiver._rollup = EventRollup([RULE])
    receiver._spool_state['max_rows'] = 1
    receiver.batch = [event(), event(), event(src_port=80), event(src_port=80), event(src_port=80)]
    receiver._flush_batch()
    assert receiver.health_snapshot()['writes']['grouped_events'] == 1
    assert receiver.stats['staged'] == 1
    assert receiver.stats['spool_dropped'] == receiver.stats['dropped'] == 3
    assert receiver._spool.due(1)[0]['occurrence_count'] == 2
    receiver.db.insert_logs_batch.return_value = InsertResult(dropped=1, dropped_repeats=1, commit_ms=50)
    assert receiver._retry_spool(coalesce=True)
    assert receiver.stats['dropped'] == 5
    assert receiver._spool.rows == 0


def test_grouping_failure_falls_back_to_individual_records(receiver, monkeypatch):
    def failure(rows):
        raise ValueError('synthetic failure')
    monkeypatch.setattr(receiver._rollup, 'combine', failure)
    receiver.batch = [event(), event()]
    receiver._flush_batch()
    assert receiver._spool.rows == 2
    assert receiver.stats['dropped'] == 0


def test_database_denied_wal_access_preserves_rows_and_stops_sampling(monkeypatch):
    db = Database({})
    cursor = MagicMock()
    def permission_error(sql):
        if sql.startswith('SELECT'):
            raise psycopg2.errors.InsufficientPrivilege()
    cursor.execute.side_effect = permission_error
    @contextmanager
    def connection():
        conn = MagicMock()
        conn.cursor.return_value.__enter__.return_value = cursor
        yield conn
    monkeypatch.setattr(db, 'get_conn', connection)
    monkeypatch.setattr(db, '_execute_log_insert', lambda cur, logs: len(logs))
    for _ in range(35):
        result = db.insert_logs_batch([event()])
        assert result.inserted == 1 and result.wal_bytes is None and result.commit_ms >= 0
    assert [call.args[0].split()[0] for call in cursor.execute.call_args_list] == [
        'SAVEPOINT', 'SELECT', 'ROLLBACK', 'RELEASE']


def test_delivery_replays_group_once_and_reports_real_sql_measures(receiver, dashboard_store_db):
    fixture = dashboard_store_db
    fixture.install()
    receiver.db = fixture.database
    receiver._rollup = EventRollup([RULE])
    receiver.batch = [event(), event(), event(rule_action='block')]
    receiver._flush_batch()
    assert receiver._spool.rows == 2
    stored = receiver._spool.due(3)
    assert receiver._retry_spool()
    snapshot = receiver.health_snapshot()
    measures = snapshot['writes']
    assert measures['wal_rows'] == 2 and measures['wal_bytes_per_row'] > 0
    assert measures['commit_count'] == 1 and measures['commit_last_ms'] >= 0
    assert measures['grouped_events'] == 1 and measures['rollup_enabled'] is True
    assert snapshot['spool']['compressed_rows'] == 2
    assert snapshot['stats']['inserted'] == 2
    assert receiver.db.insert_logs_batch(stored).duplicates == 2
    assert fixture.execute('SELECT occurrence_count, last_seen_at=timestamp FROM logs ORDER BY id') == [
        (2, True), (None, None)]
    assert fixture.execute('SELECT COUNT(*) FROM dashboard_events') == [(2,)]
