"""Lossless, independently decodable rows for the durable SQLite retry queue.

SQLite returns legacy JSON TEXT as str and compressed BLOBs as bytes. The
payload_bytes column always counts UTF-8 JSON bytes before compression.
"""

import json
import zlib


# This is an on-disk format. Never edit the v1 dictionary, even for renamed
# fields. New dictionaries need a new tag and a decoder for prior versions.
# All examples are synthetic. No records from a running collector are needed.
_V1 = b'UIS\x01'
_V1_DICT = (
    b'{"log_type":"dns","dns_query":"host.example.test","dns_type":"A","dns_answer":"192.0.2.2"}'
    b'{"log_type":"system","event_source":"kernel","event_name":null,"message":""}'
    b'{"log_type":"firewall","rule_name":"example","rule_desc":null,"interface_in":"br0",'
    b'"interface_out":"eth0","src_ip":"192.0.2.1","dst_ip":"203.0.113.1","protocol":"tcp",'
    b'"src_port":40000,"dst_port":443,"service_name":"https","mac_address":null,'
    b'"rule_action":"allow","direction":"outbound","hostname":"example.test",'
    b'"timestamp":"2026-01-01T00:00:00+00:00","raw_log":"2026-01-01T00:00:00+00:00 '
    b'example.test kernel: [example] IN=br0 OUT=eth0 MAC= SRC=192.0.2.1 DST=203.0.113.1 '
    b'LEN=60 TOS=0x00 PREC=0x00 TTL=63 ID=0 DF PROTO=TCP SPT=40000 DPT=443 WINDOW=65535 '
    b'RES=0x00 SYN URGP=0","source":"syslog","src_device_name":null,"dst_device_name":null,'
    b'"remote_ip":"203.0.113.1","threat_score":null,"threat_categories":null,'
    b'"asn_number":null,"asn_name":null,"ingest_id":"00000000-0000-4000-8000-000000000000"}'
)
_MAX_JSON = 64 * 1024


def encode_payload(text):
    """Compress compact, ASCII-escaped JSON only when it can save space."""
    if not 128 <= len(text) <= _MAX_JSON or not text.isascii():
        return text
    try:
        encoder = zlib.compressobj(level=1, memLevel=5, zdict=_V1_DICT)
        packed = _V1 + encoder.compress(text.encode('ascii')) + encoder.flush()
    except zlib.error:
        # A compression failure must never turn a valid batch into a drop.
        return text
    return packed if len(packed) < len(text) else text


def decode_text(payload, length):
    """Reject unsupported, truncated, trailing or oversized data before replay."""
    if isinstance(payload, str):
        if len(payload.encode('utf-8')) != length:
            raise ValueError('Invalid spool JSON length')
        return payload
    if not isinstance(payload, bytes) or not payload.startswith(_V1):
        raise ValueError('Unknown spool payload format')
    if type(length) is not int or not len(payload) < length <= _MAX_JSON:
        raise ValueError('Invalid compressed spool length')
    decoder = zlib.decompressobj(zdict=_V1_DICT)
    try:
        raw = decoder.decompress(payload[len(_V1):], length + 1)
    except zlib.error:
        raise ValueError('Invalid compressed spool payload') from None
    if len(raw) != length or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
        raise ValueError('Incomplete or oversized compressed spool payload')
    return raw.decode('ascii')


def decode_record(payload, length, ingest_id):
    """Never deliver a row under a different key than SQLite will acknowledge."""
    record = json.loads(decode_text(payload, length))
    if not isinstance(record, dict) or 'ingest_id' not in record or str(record['ingest_id']) != ingest_id:
        raise ValueError('Invalid spool record identity')
    return record


class PendingRollupError(ValueError):
    """The older receiver would silently lose occurrence metadata."""


def check_spool(path, restore_json=False):
    """Validate a stopped spool or atomically return its BLOB rows to JSON."""
    import sqlite3
    from contextlib import closing
    from pathlib import Path

    mode = 'rw' if restore_json else 'ro'
    uri = Path(path).resolve().as_uri() + '?mode=' + mode
    total = compressed = 0
    with closing(sqlite3.connect(uri, uri=True, timeout=0)) as conn, conn:
        if restore_json:
            conn.execute('PRAGMA synchronous=FULL')
            conn.execute('PRAGMA locking_mode=EXCLUSIVE')
            conn.execute('BEGIN EXCLUSIVE')
        else:
            conn.execute('BEGIN')
        if conn.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError('SQLite quick check failed')
        # Do not mutate a table while iterating over an active SELECT on it.
        first = -(1 << 63)
        while True:
            batch = conn.execute('SELECT rowid,payload,payload_bytes,ingest_id FROM pending '
                                 'WHERE rowid >= ? ORDER BY rowid LIMIT 64', (first,)).fetchall()
            if not batch:
                break
            for rowid, payload, length, key in batch:
                text = decode_text(payload, length)
                row = decode_record(text, length, key)
                if restore_json and (row.get('occurrence_count') is not None or row.get('last_seen_at') is not None):
                    raise PendingRollupError('Drain pending event groups with the current receiver first.')
                total += 1
                if isinstance(payload, bytes):
                    compressed += 1
                    if restore_json:
                        conn.execute('UPDATE pending SET payload=? WHERE rowid=?', (text, rowid))
            if batch[-1][0] == (1 << 63) - 1:
                break
            first = batch[-1][0] + 1
        if restore_json and conn.execute("SELECT 1 FROM pending WHERE typeof(payload)!='text' LIMIT 1").fetchone():
            raise ValueError('Some pending records could not be restored')
    return total, compressed


if __name__ == '__main__':
    import argparse
    import sqlite3

    parser = argparse.ArgumentParser(description='Check a stopped retry spool. Back it up before converting.')
    parser.add_argument('path', help='Path to an existing SQLite retry spool')
    parser.add_argument('--restore-json', action='store_true', help='Convert compressed rows for older receivers')
    args = parser.parse_args()
    try:
        total, compressed = check_spool(args.path, args.restore_json)
    except PendingRollupError as exc:
        parser.exit(1, f'{exc}\n')
    except (OSError, ValueError, sqlite3.Error, RecursionError) as exc:
        parser.exit(1, f'Cannot verify or restore this spool ({type(exc).__name__}). Check the stopped copy.\n')
    action = 'restored to JSON' if args.restore_json else 'compressed'
    print(f'Verified {total} pending records, {compressed} {action}.')
