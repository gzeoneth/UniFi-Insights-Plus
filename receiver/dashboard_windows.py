"""Incremental Dashboard aggregates over exact, versioned time intervals.

Each writer advances its own counters in the same transaction as the facts.
Ordinary ingestion therefore never contends for a shared summary row. A
reader reuses aggregates only after checking those counters in the same
read-only repeatable snapshot as the live edges. No TTL decides freshness.
"""

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import logging
import os
from threading import Lock
from time import monotonic

from psycopg2 import errors

from dashboard_queries import FIXED_MINUTES, period_expression
from request_work import phase


_MARKER = 'Insights dashboard interval revisions v1'
_STEP = timedelta(minutes=15)
_MAX_BYTES = 32 * 1024 * 1024
_MAX_VALUE = 8 * 1024 * 1024
_MAX_ENTRIES = 128
_cache = OrderedDict()
_lock = Lock()
_size = 0


def enabled():
    return os.getenv('DASHBOARD_WINDOWS_ENABLED', 'true').strip().lower() in (
        '1', 'true', 'yes', 'on')


def install(cur, schema):
    """Caller holds the analytics migration lock. Never replace unrelated data."""
    from dashboard_store import _table, _exists

    changes = _table(schema, 'dashboard_window_versions')
    facts = _table(schema, 'dashboard_events')
    active = enabled() and cur.connection.info.server_version >= 140000
    if active and _exists(cur, changes):
        cur.execute("SELECT obj_description(%s::regclass,'pg_class')", (changes,))
        if cur.fetchone()[0] != _MARKER:
            logging.getLogger(__name__).warning(
                'Unrecognized dashboard interval table. Skipping aggregate reuse.')
            active = False
    elif active:
        cur.execute(f"""CREATE TABLE {changes} (
            bucket timestamptz NOT NULL, writer integer NOT NULL,
            revision bigint NOT NULL, PRIMARY KEY(bucket,writer))""")
        cur.execute(f"COMMENT ON TABLE {changes} IS %s", [_MARKER])

    if active:
        # These are planner statistics, with no per-event index writes. The
        # normal analyze cycle collects them outside the install transaction.
        for bucket, minutes in FIXED_MINUTES.items():
            name = _table(schema, f'dashboard_bin_{minutes}m')
            expression = period_expression(bucket, utc=True)
            cur.execute(f'CREATE STATISTICS IF NOT EXISTS {name} ON ({expression}) FROM {facts}')

    for op, transition, rows in (
        ('insert', 'NEW TABLE AS inserted', 'SELECT timestamp FROM inserted'),
        ('delete', 'OLD TABLE AS removed', 'SELECT timestamp FROM removed'),
        ('update', 'OLD TABLE AS removed NEW TABLE AS inserted',
         'SELECT timestamp FROM removed UNION ALL SELECT timestamp FROM inserted'),
    ):
        name = 'dashboard_window_' + op
        func = _table(schema, name)
        cur.execute(f'DROP TRIGGER IF EXISTS {name} ON {facts}')
        if not active:
            continue
        # One row per affected interval per backend, even for multi-row
        # INSERT ... ON CONFLICT UPDATE and timestamp moves across intervals.
        cur.execute(f"""CREATE OR REPLACE FUNCTION {func}() RETURNS trigger
            LANGUAGE plpgsql AS $body$
            BEGIN
                INSERT INTO {changes} AS v (bucket, writer, revision)
                SELECT DISTINCT date_bin('15 minutes', timestamp, 'epoch'::timestamptz),
                                pg_backend_pid(), 1
                FROM ({rows}) r WHERE isfinite(timestamp)
                ON CONFLICT (bucket, writer) DO UPDATE SET revision=v.revision+1;
                RETURN NULL;
            END $body$""")
        cur.execute(f"""CREATE TRIGGER {name} AFTER {op} ON {facts}
            REFERENCING {transition} FOR EACH STATEMENT EXECUTE FUNCTION {func}()""")


def prune(cur):
    """Only purge buckets strictly outside every eligible reader's horizon."""
    from dashboard_store import _schema, _table
    versions = _table(_schema(cur), 'dashboard_window_versions')
    cur.execute("SELECT obj_description(to_regclass(%s),'pg_class')", [versions])
    if cur.fetchone()[0] == _MARKER:
        cur.execute(f"""DELETE FROM {versions} WHERE ctid IN (
            SELECT ctid FROM {versions}
            WHERE bucket < now() - interval '192 hours' ORDER BY bucket LIMIT 4096)""")


def _floor(value):
    return value - (value - datetime(1970, 1, 1, tzinfo=timezone.utc)) % _STEP


@dataclass(frozen=True)
class Window:
    start: datetime
    end: datetime
    cutoff: datetime
    visibility: tuple
    key: tuple
    utc: bool = False

    def bounds(self, edges):
        if edges:
            return ('((timestamp >= %s AND timestamp < %s) OR timestamp >= %s)',
                    [self.cutoff, self.start, self.end])
        return '(timestamp >= %s AND timestamp < %s)', [self.start, self.end]

    def _scope(self, edges):
        where, params = self.bounds(edges)
        condition, extra = self.visibility
        return f'{where} AND ({condition})', params + extra

    @property
    def interior(self):
        return self._scope(False)

    @property
    def edges(self):
        return self._scope(True)

    def lookup(self, part):
        key = self.key, part
        with _lock:
            if key not in _cache:
                return None
            value, size, inserted = _cache[key]
            if monotonic() - inserted > 1800:
                return None
            _cache.move_to_end(key)
            return value

    def remember(self, part, value):
        global _size
        if value is not False and not isinstance(value, (bytes, str)):
            raise TypeError('dashboard cache requires an immutable payload')
        size = len(value.encode() if isinstance(value, str) else value or b'')
        if size > _MAX_VALUE:
            value, size = False, 0
        key = self.key, part
        with _lock:
            old = _cache.pop(key, None)
            _size += size - (old[1] if old else 0)
            _cache[key] = (value, size, monotonic())
            while len(_cache) > _MAX_ENTRIES or _size > _MAX_BYTES:
                _size -= _cache.popitem(last=False)[1][1]


def window_for(cur, cutoff, scope, *, source):
    if source != 'dashboard_events' or not enabled() or cur.connection.info.server_version < 140000:
        return None
    where, params = scope or ('timestamp >= %s', [cutoff])
    # Accept only the base condition and the suffix produced by append_exclusions.
    prefix = '(timestamp >= %s) AND '
    if not params or params[0] != cutoff:
        return None
    if where == 'timestamp >= %s':
        condition = 'TRUE'
    elif where.startswith(prefix):
        condition = where[len(prefix):]
    else:
        return None
    start = _floor(cutoff) + _STEP
    with phase('stats_validation'):
        cur.execute('SAVEPOINT dashboard_window_probe')
        try:
            # A sum of strictly increasing per-writer counts is monotonic
            # across snapshots. Pruning is outside the eligible interval.
            cur.execute("""
                WITH span AS (SELECT date_bin('15 minutes', now(), 'epoch'::timestamptz) AS stop)
                SELECT stop, current_setting('TimeZone') AS zone, current_database(), current_user,
                       current_setting('DateStyle') AS date_style,
                       'dashboard_events'::regclass::oid, s.epoch,
                       pg_relation_filenode('dashboard_events'::regclass) AS events_file,
                       pg_relation_filenode('dashboard_window_versions'::regclass) AS versions_file,
                       (SELECT array_agg(ROW(t.oid,t.xmin)::text ORDER BY t.oid)
                          FROM pg_trigger t WHERE t.tgrelid='dashboard_events'::regclass
                          AND t.tgenabled IN ('O','A') AND t.tgname IN
                          ('dashboard_window_insert','dashboard_window_update','dashboard_window_delete')),
                       (SELECT coalesce(sum(revision),0) FROM dashboard_window_versions
                          WHERE bucket >= %s AND bucket < stop)
                FROM span, dashboard_store_state s WHERE s.id=1
                  AND %s >= now() - interval '168 hours' AND %s < stop
                  AND (SELECT relnamespace FROM pg_class WHERE oid='dashboard_events'::regclass)
                    = (SELECT relnamespace FROM pg_class WHERE oid='dashboard_window_versions'::regclass
                       AND relpersistence='p' AND obj_description(oid, 'pg_class')=%s)
                  AND current_setting('transaction_isolation')='repeatable read'
                  AND current_setting('transaction_read_only')='on'
            """, (start, start, start, _MARKER))
            row = cur.fetchone()
        except (errors.UndefinedTable, errors.UndefinedColumn, errors.InsufficientPrivilege):
            cur.execute('ROLLBACK TO SAVEPOINT dashboard_window_probe')
            row = None
        cur.execute('RELEASE SAVEPOINT dashboard_window_probe')
    if not row:
        return None
    end, zone, *identity, triggers, revision = row.values() if isinstance(row, dict) else row
    if not triggers or len(triggers) != 3:
        return None
    # Keep exclusion values out of the process-wide keys. SQL adapters
    # distinguish numeric and string values and nested lists exactly.
    signature = sha256(cur.mogrify(where, [start, *params[1:]])).digest()
    key = (cur.connection.info.host, cur.connection.info.port, zone, *identity,
           tuple(triggers), start, end, revision, signature)
    return Window(start, end, cutoff, (condition, list(params[1:])), key,
                  utc=zone in ('UTC', 'Etc/UTC', 'GMT'))
