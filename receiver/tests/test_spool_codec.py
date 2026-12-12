"""Payload format compatibility, durable counters and offline downgrade."""

import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import zlib

import pytest

from ingest_queue import RetrySpool
from spool_codec import check_spool, decode_record, decode_text, encode_payload


def event(index):
    return {'ingest_id': str(index), 'log_type': 'firewall', 'src_ip': '192.0.2.1',
            'raw_log': f'event {index} ' + 'example.test café ' * 20,
            'threat_categories': ['synthetic', None]}


def serialized(row):
    return json.dumps(row, separators=(',', ':'))


def test_v1_fixture_stays_readable():
    # A saved synthetic compressed record also pins the decoder dictionary.
    packed = bytes.fromhex('55495301783f67fb28e72326671457e69564a4966426433d4e6cf246'
                           '240aac515f354c00305490c31d9c736a018dd78d04')
    assert decode_record(packed, 344, 'test') == {
        'log_type': 'firewall', 'rule_name': 'synthetic',
        'src_ip': '192.0.2.1', 'dst_ip': '203.0.113.1',
        'raw_log': 'example.test kernel: ' + 'z' * 200, 'ingest_id': 'test'}


def test_small_incompressible_and_oversized_rows_keep_legacy_format():
    for value in ('{}', ''.join(chr(i) for i in range(128)), 'x' * 65537):
        assert encode_payload(value) == value
    text = 'x' * 65536
    assert decode_text(encode_payload(text), len(text)) == text


def test_mixed_rows_restart_retry_and_opt_out(tmp_path, monkeypatch):
    path = tmp_path / 'queue.sqlite3'
    small, first, second = {'ingest_id': 'a'}, event(1), event(2)
    monkeypatch.delenv('INGEST_SPOOL_COMPRESSION', raising=False)
    spool = RetrySpool(path)
    try:
        assert spool.snapshot()['compression_enabled']
        spool.stage([small, first])
        assert spool.conn.execute('SELECT typeof(payload) FROM pending ORDER BY rowid').fetchall() == [
            ('text',), ('blob',)]
        assert spool.due(2) == [small, first]
        spool.acknowledge([small, first], [first], now=100)
    finally:
        spool.close()
    monkeypatch.setenv('INGEST_SPOOL_COMPRESSION', 'off')
    spool = RetrySpool(path)
    try:
        assert not spool.snapshot()['compression_enabled']
        spool.stage([second])
        assert spool.due(2, now=100) == []
        assert spool.due_batch(2, now=101) == ([first, second], True)
        state = spool.snapshot()
        assert state['compressed_rows'] == 0
        assert state['original_bytes'] == state['encoded_bytes'] == len(serialized(second))
        spool.acknowledge([first], [], defer_success=True)
        assert spool.snapshot()['ack_pending_bytes'] == len(serialized(first))
        assert spool.snapshot()['bytes'] == len(serialized(second))
        assert spool.due(2) == [second]
    finally:
        spool.close()


def test_only_new_committed_rows_affect_totals_and_capacity(tmp_path):
    row = event(1)
    size = len(serialized(row))
    spool = RetrySpool(tmp_path / 'queue.sqlite3', max_bytes=size)
    try:
        spool.conn.execute("""CREATE TRIGGER fail BEFORE INSERT ON pending
                              BEGIN SELECT RAISE(ABORT,'test failure'); END""")
        with pytest.raises(sqlite3.IntegrityError):
            spool.stage([row])
        before = spool.snapshot()
        assert before['compressed_rows'] == before['original_bytes'] == before['encoded_bytes'] == 0
        spool.conn.execute('DROP TRIGGER fail')
        assert spool.stage([row, row, event(2)]) == ([row, row], 1)
        assert spool.stage([row]) == ([row], 0)
        state = spool.snapshot()
        assert state['compressed_rows'] == 1
        assert state['original_bytes'] == state['bytes'] == size
        assert state['encoded_bytes'] == spool.conn.execute('SELECT length(payload) FROM pending').fetchone()[0]
        assert state['encoded_bytes'] < size
        spool.acknowledge([row], [])
        assert spool.bytes == 0
        assert spool.snapshot()['original_bytes'] == size
    finally:
        spool.close()


def test_decoder_requires_one_complete_bounded_stream():
    text = serialized(event(1))
    packed = encode_payload(text)
    assert isinstance(packed, bytes)
    for invalid in [packed[:-1], packed + packed, packed + b'junk', b'UIS\x02' + packed[4:],
                    packed[:-4] + b'\0' * 4, packed[:4] + zlib.compress(b'z' * 1024 * 1024)]:
        with pytest.raises(ValueError):
            decode_text(invalid, len(text))
    for length in [0, len(text) - 1, len(text) + 1, 65537]:
        with pytest.raises(ValueError):
            decode_text(packed, length)
    with pytest.raises(ValueError, match='identity'):
        decode_record(packed, len(text), 'different')
    with pytest.raises(ValueError, match='length'):
        decode_text(text, len(text) - 1)


def test_process_exit_before_ack_restores_compressed_batch(tmp_path):
    path = tmp_path / 'queue.sqlite3'
    script = '''
import os, sys
from ingest_queue import RetrySpool
spool = RetrySpool(sys.argv[1])
rows = [{'ingest_id': str(i), 'raw_log': 'synthetic ' * 100} for i in range(5)]
spool.stage(rows)
spool.acknowledge(rows, [], defer_success=True)
assert spool.snapshot()['compressed_rows'] == 5
os._exit(17)
'''
    env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1]), INGEST_SPOOL_COMPRESSION='on')
    result = subprocess.run([sys.executable, '-c', script, str(path)], env=env,
                            capture_output=True, timeout=10)
    assert result.returncode == 17, result.stderr.decode()
    spool = RetrySpool(path)
    try:
        assert spool.due(5) == [{'ingest_id': str(i), 'raw_log': 'synthetic ' * 100} for i in range(5)]
    finally:
        spool.close()


def test_offline_downgrade_preserves_ids_order_and_retry_metadata(tmp_path):
    path = tmp_path / 'test queue #1.sqlite3'
    rows = [{'ingest_id': 'a'}] + [event(i) for i in range(130)]
    spool = RetrySpool(path)
    query = 'SELECT rowid,ingest_id,payload_bytes,created_at,attempts,next_retry_at FROM pending ORDER BY rowid'
    try:
        spool.stage(rows)
        spool.acknowledge(rows, rows, now=100)
        expected = spool.conn.execute(query).fetchall()
    finally:
        spool.close()
    assert check_spool(path) == (131, 130)
    assert check_spool(path, restore_json=True) == (131, 130)
    assert check_spool(path) == (131, 0)
    legacy = sqlite3.connect(path)
    try:
        assert legacy.execute(query).fetchall() == expected
        assert [json.loads(payload) for (payload,) in legacy.execute(
            'SELECT payload FROM pending ORDER BY rowid')] == rows
    finally:
        legacy.close()


def test_corruption_retains_pending_and_aborts_entire_downgrade(tmp_path):
    path = tmp_path / 'queue.sqlite3'
    spool = RetrySpool(path)
    try:
        spool.stage([event(1), event(2)])
        with spool.conn:
            spool.conn.execute("UPDATE pending SET payload=? WHERE ingest_id='2'", (b'unknown',))
        with pytest.raises(ValueError, match='Unknown'):
            spool.due(2)
        assert spool.snapshot()['rows'] == 2
    finally:
        spool.close()
    with pytest.raises(ValueError, match='Unknown'):
        check_spool(path, restore_json=True)
    conn = sqlite3.connect(path)
    try:
        assert conn.execute("SELECT count(*) FROM pending WHERE typeof(payload)='blob'").fetchone() == (2,)
    finally:
        conn.close()
    missing = tmp_path / 'missing.sqlite3'
    with pytest.raises(sqlite3.Error):
        check_spool(missing, restore_json=True)
    assert not missing.exists()


def test_encoder_failure_falls_back_to_json(monkeypatch):
    def fail(**kwargs):
        raise zlib.error('synthetic encoder failure')

    monkeypatch.setattr(zlib, 'compressobj', fail)
    text = serialized(event(1))
    assert encode_payload(text) == text


def test_restore_requires_stopped_receiver_and_no_pending_event_groups(tmp_path):
    path = tmp_path / 'queue.sqlite3'
    spool = RetrySpool(path)
    rows = [event(1), dict(event(2), occurrence_count=3, last_seen_at='2026-01-01T00:00:00+00:00')]
    try:
        spool.stage(rows)
        with pytest.raises(sqlite3.OperationalError):
            check_spool(path, restore_json=True)
    finally:
        spool.close()
    with pytest.raises(ValueError, match='Drain'):
        check_spool(path, restore_json=True)
    assert check_spool(path) == (2, 2)
    spool = RetrySpool(path)
    try:
        assert spool.due(2) == rows
    finally:
        spool.close()
