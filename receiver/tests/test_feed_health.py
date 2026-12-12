"""Synthetic receipt, parsing, storage freshness, privacy and recovery."""

from datetime import datetime, timezone
import json
import logging
from types import SimpleNamespace

import pytest

import feed_health
from feed_health import FeedMonitor, public_feeds
from ingest_health import collection_state
from tests.test_ingest_queue import receiver
from tests.test_ingest_health import route, snapshot


A, B = ('192.0.2.15', 514), ('2001:db8::4', 514)
ENV = {'INGEST_EXPECTED_GATEWAYS': '192.0.2.15, 2001:db8::4'}


@pytest.fixture
def clock(monkeypatch):
    time = SimpleNamespace(now=1767225600.0)
    time.time = time.monotonic = lambda: time.now
    monkeypatch.setattr(feed_health, 'time', time)
    return time


def event(t):
    return dict(log_type='firewall', timestamp=datetime.fromtimestamp(t, timezone.utc).isoformat())


def receive(feeds, t, addr=A):
    row = event(t)
    feeds.received(addr, t)
    feeds.parsed(addr, t, row)
    return row


def source(monitor, i=0):
    return monitor.snapshot()['sources'][i]


def test_never_seen_grace_and_expired_silence_despite_normal_workers(clock):
    monitor = FeedMonitor({})
    clock.now += 119.99
    assert source(monitor)['state'] == 'waiting'
    clock.now += 1
    assert source(monitor)['state'] == 'silent'
    live = snapshot(stats={}, feeds=monitor.snapshot())
    assert collection_state(live)['attention_reasons'] == ['feed_silent']
    monitor.committed([receive(monitor, clock.now)])
    assert source(monitor)['state'] == 'healthy'
    clock.now += 44 * 60
    live['feeds'] = monitor.snapshot()
    result = collection_state(live)
    assert result['state'] == 'delayed' and result['incomplete']
    assert result['attention_reasons'] == ['feed_silent']


def test_packet_parse_commit_and_age_boundaries(clock):
    m = FeedMonitor({'INGEST_FEED_GRACE_SECONDS': '0'})
    row = receive(m, clock.now)
    assert '_feed_tag' not in row
    m.committed([row])
    clock.now += 60
    assert source(m)['state'] == 'silent'
    m.received(A, clock.now)
    m.parsed(A, clock.now, {'log_type': 'system'})
    assert source(m)['state'] == 'no_firewall'
    current = receive(m, clock.now)
    assert source(m)['state'] == 'delayed'
    m.committed([row])  # replay does not advance event time
    assert source(m)['state'] == 'delayed'
    m.committed([current, row])
    assert source(m)['state'] == 'healthy'
    assert source(m)['max_firewall_gap_seconds'] == 60
    clock.now += 2
    m.committed([receive(m, clock.now)])
    assert source(m)['max_firewall_gap_seconds'] == 60


def test_replay_and_expired_stages_respect_startup_grace(clock):
    m = FeedMonitor({})
    receive(m, clock.now)
    m.committed([event(clock.now - 180)])
    assert source(m)['state'] == 'waiting'
    clock.now += 119
    assert source(m)['state'] == 'waiting'
    clock.now += 1
    assert source(m)['state'] == 'silent'


def test_late_parsing_uses_packet_arrival_even_if_recently_dequeued(clock):
    m = FeedMonitor({})
    clock.now += 150
    m.received(A, clock.now)
    m.parsed(A, clock.now - 85, event(clock.now - 85))
    assert source(m)['state'] == 'no_firewall'
    assert source(m)['firewall_age_seconds'] == 85


def test_configured_sources_are_independent_and_bound_by_transport(clock):
    m = FeedMonitor(ENV)
    clock.now += 180
    other = receive(m, clock.now, ('198.51.100.5', 514))
    assert '_feed_tag' not in other
    m.committed([dict(other, hostname=A[0])])
    assert [source(m, i)['state'] for i in range(2)] == ['silent', 'silent']
    early = receive(m, clock.now, ('::ffff:' + A[0], 1234, 0, 0))
    m.committed([early])
    assert source(m)['state'] == 'healthy'
    assert source(m, 1)['state'] == 'silent'
    late = receive(m, clock.now, B)
    m.committed([late])
    assert source(m, 1)['state'] == 'healthy'
    clock.now += 65
    m.committed([receive(m, clock.now, B)])
    assert source(m)['state'] == 'silent'
    assert source(m, 1)['state'] == 'healthy'
    assert not any(s in json.dumps(m.snapshot()) for s in (A[0], B[0], early['_feed_tag']))
    # Starting a new receiver with the same order must not credit old rows.
    reset = FeedMonitor(ENV)
    reset.committed([early, late])
    assert source(reset)['stored_age_seconds'] is None


@pytest.mark.parametrize('bad', ['bad', '', None, '2026-01-01T00:00:00', 42, {}, []])
def test_unusable_stamp_cannot_hide_storage_delay(clock, bad):
    m = FeedMonitor({})
    clock.now += 130
    row = receive(m, clock.now)
    m.committed([dict(row, timestamp=bad), event(clock.now + 3600)])
    assert source(m)['state'] == 'delayed'
    m.committed([dict(event(clock.now - 100), last_seen_at=row['timestamp'])])
    assert source(m)['state'] == 'healthy'


@pytest.mark.parametrize('key,value', [
    ('INGEST_EXPECTED_GATEWAYS', 'gateway.example.test'),
    ('INGEST_EXPECTED_GATEWAYS', '192.0.2.1,::ffff:192.0.2.1'),
    ('INGEST_EXPECTED_GATEWAYS', '192.0.2.5,'),
    ('INGEST_EXPECTED_GATEWAYS', ','.join(f'192.0.2.{i}' for i in range(1, 18))),
    ('INGEST_FEED_TIMEOUT_SECONDS', '-1'),
    ('INGEST_FEED_TIMEOUT_SECONDS', '86401'),
    ('INGEST_FEED_GRACE_SECONDS', 'abc'),
])
def test_bad_config_surfaces_without_ingest_exception_or_private_value(key, value, caplog):
    m = FeedMonitor({key: value})
    m.committed([receive(m, 1000)])
    feeds = m.snapshot()
    assert feeds == {'mode': 'invalid', 'sources': []}
    assert collection_state(snapshot(stats={}, feeds=feeds))['attention_reasons'] == ['feed_config']
    assert value not in caplog.text


def test_opt_out_and_alert_transitions(clock, caplog):
    disabled = FeedMonitor({'INGEST_FEED_TIMEOUT_SECONDS': '0'})
    disabled.committed([receive(disabled, clock.now)])
    assert disabled.snapshot() == {'mode': 'disabled', 'sources': []}
    m = FeedMonitor({'INGEST_FEED_TIMEOUT_SECONDS': '10', 'INGEST_FEED_GRACE_SECONDS': '5'})
    clock.now += 5
    with caplog.at_level(logging.INFO, logger='receiver.feeds'):
        for _ in range(3):
            m.log_changes(m.snapshot())
        m.committed([receive(m, clock.now)])
        for _ in range(2):
            m.log_changes(m.snapshot())
    assert caplog.text.count('silent') == caplog.text.count('recovered') == 1
    assert A[0] not in caplog.text


def test_public_route_recomputes_slot_state_ages_and_staleness(route, clock):
    module, path, deps = route
    monitor = FeedMonitor({})
    clock.now += 120
    monitor.committed([receive(monitor, clock.now)])
    clock.now += 59
    feeds = monitor.snapshot()
    feeds.update(address=A[0])
    feeds['sources'][0].update(slot=A[0], state=A[0], label=A[0], max_firewall_gap_seconds=A[0])
    raw = snapshot(stats={}, feeds=feeds)
    raw['updated_at'] -= 2
    path.write_text(json.dumps(raw))
    result = module.read_ingest_health()
    assert result['feeds']['sources'][0]['slot'] == 1
    assert result['collection']['attention_reasons'] == ['feed_silent']
    assert result['state'] == 'ready'  # worker liveness remains separate
    assert A[0] not in json.dumps(result)
    raw['updated_at'] -= 30
    path.write_text(json.dumps(raw))
    stale = module.read_ingest_health()
    assert stale['feeds']['sources'][0]['state'] == 'unknown'
    assert stale['collection']['attention_reasons'] == ['stale_snapshot']
    deps.get_conn.assert_not_called()


@pytest.mark.parametrize('bad', [None, 'invalid', -1, True, float('nan'), float('inf'), 10**400])
def test_malformed_snapshot_does_not_publish_arbitrary_data(bad):
    raw = FeedMonitor({}).snapshot()
    raw['sources'][0]['packet_age_seconds'] = bad
    if bad is None:
        raw['sources'] *= 25
    assert public_feeds(raw) == {'mode': 'invalid', 'sources': []}


def test_real_spool_and_parse_confirm_only_successfully_committed_events(receiver, clock, monkeypatch):
    import main
    from db import InsertResult
    receiver._feeds = FeedMonitor(ENV)
    clock.now += 130
    monkeypatch.setattr(main, 'parse_log', lambda raw: dict(event(clock.now), raw_log=raw))
    receiver._handle_message(b'synthetic event', A, received_at=clock.now)
    receiver._flush_batch()
    assert source(receiver._feeds)['state'] == 'delayed'
    receiver.db.insert_logs_batch.side_effect = lambda rows: InsertResult(retryable=rows)
    receiver._retry_spool()
    assert source(receiver._feeds)['stored_age_seconds'] is None
    receiver._db_retry_at = 0
    with receiver._spool.conn:
        receiver._spool.conn.execute('UPDATE pending SET next_retry_at=0')
    receiver.db.insert_logs_batch.side_effect = lambda rows: InsertResult(inserted=len(rows))
    receiver._retry_spool()
    assert source(receiver._feeds)['state'] == 'healthy'
    assert source(receiver._feeds, 1)['state'] == 'silent'
    assert receiver._spool.rows == 0
    assert receiver.stats['dropped'] == 0


@pytest.mark.parametrize('failure', ['dropped', 'deferred', 'unidentified'])
def test_mixed_batch_only_credits_known_successes(receiver, clock, monkeypatch, failure):
    import main
    from db import InsertResult

    receiver._feeds = FeedMonitor(ENV)
    clock.now += 130
    monkeypatch.setattr(main, 'parse_log', lambda raw: dict(event(clock.now), raw_log=raw))
    for addr in (A, B):
        receiver._handle_message(b'synthetic event', addr, received_at=clock.now)
    receiver._flush_batch()

    def insert(rows):
        if failure == 'deferred':
            return InsertResult(inserted=1, retryable=[rows[1]])
        bad = [rows[1]['ingest_id']] if failure == 'dropped' else []
        return InsertResult(inserted=1, dropped=1, dropped_ingest_ids=bad)

    receiver.db.insert_logs_batch.side_effect = insert
    receiver._retry_spool()
    assert source(receiver._feeds)['state'] == ('delayed' if failure == 'unidentified' else 'healthy')
    assert source(receiver._feeds, 1)['state'] == 'delayed'
    assert receiver._spool.rows == int(failure == 'deferred')
