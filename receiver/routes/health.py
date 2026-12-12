"""Health check endpoint."""

import logging
import json
import math
import time
import os
import re
import shutil
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException

from db import Database, is_external_db, read_health_snapshot
from enrichment import get_abuseipdb_stats
from ingest_health import collection_state, receiver_state
from ingest_runtime import status_path
from feed_health import public_feeds
from deps import get_conn, put_conn, APP_VERSION

logger = logging.getLogger('api.health')

router = APIRouter()


_COUNTERS = (
    'received', 'parsed', 'filtered', 'failed', 'staged', 'inserted', 'duplicates',
    'flush_errors', 'dropped', 'parse_exceptions', 'enrich_exceptions',
    'queue_dropped', 'spool_dropped', 'spool_errors', 'delivery_attempts', 'retry_attempts', 'shutdown_dropped',
)
_PROVIDER_NAMES = ('geoip', 'asn', 'rdns', 'abuseipdb', 'unifi')
_PROVIDER_STATES = {'not_configured', 'ready', 'missing', 'error', 'pending'}
_RATE_FIELDS = ('received_per_second', 'staged_per_second', 'inserted_per_second',
                'dropped_per_second', 'queue_dropped_per_second')
_TIMING_STAGES = ('parse', 'enrich', 'spool_stage', 'spool_read', 'db_insert', 'spool_ack')
_TIMING_FIELDS = ('count', 'total_ms', 'last_ms', 'max_ms', 'mean_ms', 'last_at', 'max_at')
_WORKER_PHASES = {'idle', 'spool_open', 'parse_enrich', 'spool_stage', 'spool_read', 'db_insert', 'spool_ack'}


def dashboard_analytics_status(conn):
    """Small allowlisted progress snapshot; never count or scan event rows."""
    from dashboard_store import backfill_enabled, enabled, snapshot_state
    result = {'enabled': enabled(), 'status': 'disabled' if not enabled() else 'pending',
              'backfill_enabled': backfill_enabled(),
              'healthy': False, 'complete': False, 'coverage_from': None,
              'rows_backfilled': 0, 'updated_at': None, 'last_error': None}
    if not result['enabled']:
        return result
    try:
        with conn.cursor() as cur:
            state = snapshot_state(cur)
        conn.commit()
        if state:
            result.update({key: state.get(key) for key in
                           ('healthy', 'complete')})
            status = state.get('status')
            result['status'] = status if status in {
                'pending', 'backfill', 'ready', 'disabled', 'unsupported',
            } else 'unavailable'
            error = state.get('last_error')
            if isinstance(error, str) and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]{0,79}', error):
                result['last_error'] = error
            result['rows_backfilled'] = state.get('rows_scanned', 0)
            for key in ('coverage_from', 'updated_at'):
                value = state.get(key)
                result[key] = value.isoformat() if value else None
    except Exception:
        conn.rollback()
        result.update(status='unavailable', healthy=False)
    return result


def _number(value, default=None):
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            if math.isfinite(value) and value >= 0:
                return value
        except OverflowError:
            pass
    return default


def _mapping(value):
    return value if isinstance(value, dict) else {}


def _performance_snapshot(raw, snapshot, now):
    """Allowlist additive metrics; missing older metrics remain unknown."""
    fresh = snapshot['status'] == 'fresh'
    rates = _mapping(raw.get('rates'))
    window = _number(rates.get('window_seconds'))
    snapshot['rates'] = {'window_seconds': window}
    for field in _RATE_FIELDS:
        snapshot['rates'][field] = _number(rates.get(field)) if fresh and window else None
    snapshot['timings'] = {
        stage: {field: _number(_mapping(_mapping(raw.get('timings')).get(stage)).get(field))
                for field in _TIMING_FIELDS} for stage in _TIMING_STAGES
    }
    snapshot['batch'] = {field: _number(_mapping(raw.get('batch')).get(field))
                         for field in ('size', 'flush_interval_seconds', 'pending', 'inflight',
                                       'oldest_age_seconds')}
    snapshot['delivery'] = {field: _number(_mapping(raw.get('delivery')).get(field))
                            for field in ('batch_size', 'effective_batch_size', 'flush_interval_seconds')}
    delivery = _mapping(raw.get('delivery'))
    spool = _mapping(raw.get('spool'))
    writes = _mapping(raw.get('writes'))
    if 'adaptive_enabled' in delivery:
        value = delivery['adaptive_enabled']
        snapshot['delivery']['adaptive_enabled'] = value if type(value) is bool else None
    if 'effective_interval_seconds' in delivery:
        snapshot['delivery']['effective_interval_seconds'] = _number(delivery['effective_interval_seconds'])
    for field in ('oldest_age_seconds', 'original_bytes', 'encoded_bytes', 'compressed_rows'):
        snapshot['spool'][field] = _number(spool.get(field))
    snapshot['writes'] = {field: _number(writes.get(field)) for field in (
        'commit_count', 'commit_mean_ms', 'commit_last_ms', 'commit_max_ms',
        'wal_bytes_per_row', 'wal_rows', 'grouped_events')}
    for group, data, flag in (('spool', spool, 'compression_enabled'),
                              ('writes', writes, 'rollup_enabled')):
        snapshot[group][flag] = data.get(flag) if type(data.get(flag)) is bool else None
    storage = _mapping(_mapping(raw.get('spool')).get('storage'))
    snapshot['spool']['storage'] = {
        field: _number(storage.get(field)) for field in (
            'cache_kib', 'head_cache_rows', 'head_cache_bytes', 'head_cache_max_bytes',
            'wal_bytes', 'wal_checkpoint_bytes', 'wal_max_bytes', 'checkpoint_busy', 'checkpoint_errors')}
    snapshot['spool']['storage']['journal_mode'] = (
        storage.get('journal_mode') if storage.get('journal_mode') in ('wal', 'memory', 'delete') else None)
    snapshot['spool']['storage']['synchronous'] = 'FULL' if storage.get('synchronous') == 'FULL' else None
    snapshot['spool']['operations'] = {}
    for name in ('stage', 'due', 'acknowledge'):
        operation = _mapping(_mapping(_mapping(raw.get('spool')).get('operations')).get(name))
        phase = operation.get('phase')
        clean = {'phase': phase if phase in ('idle', 'waiting_lock', 'sql', 'commit', 'checkpoint') else None}
        for field in ('phase_started_at', 'phase_elapsed_seconds', 'errors'):
            clean[field] = _number(operation.get(field))
        for timing in ('lock_wait', 'sql', 'commit', 'checkpoint'):
            clean[timing] = {field: _number(_mapping(operation.get(timing)).get(field))
                             for field in ('count', 'last_seconds', 'max_seconds', 'total_seconds')}
        snapshot['spool']['operations'][name] = clean
    # Old receivers did not count staged records; do not imply they staged zero.
    snapshot['stats']['staged'] = _number(_mapping(raw.get('stats')).get('staged'))
    snapshot['workers'] = {}
    for name in ('producer', 'delivery'):
        worker = _mapping(_mapping(raw.get('workers')).get(name))
        clean = {field: worker.get(field) if isinstance(worker.get(field), bool) else None
                 for field in ('alive', 'failed')}
        for field in ('last_progress_at', 'busy_since', 'phase_started_at'):
            value = _number(worker.get(field))
            clean[field] = value if value and value <= now + 5 else None
        clean['progress_age_seconds'] = (
            max(0, now - clean['last_progress_at']) if clean['last_progress_at'] else None)
        phase = worker.get('phase')
        clean['phase'] = phase if isinstance(phase, str) and phase in _WORKER_PHASES else None
        snapshot['workers'][name] = clean
    snapshot['slow_operations'] = []
    operations = raw.get('slow_operations')
    for operation in operations[-32:] if isinstance(operations, list) else []:
        operation = _mapping(operation)
        stage, finished = operation.get('stage'), _number(operation.get('finished_at'))
        duration = _number(operation.get('duration_ms'))
        if stage in _TIMING_STAGES and finished and finished <= now + 5 and duration is not None:
            snapshot['slow_operations'].append(dict(stage=stage, finished_at=finished, duration_ms=duration))


def read_ingest_health():
    """Read a bounded, allowlisted process snapshot; never query DB or providers.

    A fresh file proves only that the health publisher ran. Separate worker
    liveness/progress fields reveal a stalled ingestion worker behind it.
    """
    unavailable = {'status': 'unavailable', 'state': 'unknown', 'updated_at': None,
                   'age_seconds': None, 'providers': {}}
    unavailable['collection'] = collection_state(unavailable)
    path = status_path()
    try:
        with open(path, 'r', encoding='utf-8') as stream:
            payload = stream.read(65537)
        if len(payload) > 65536:
            return dict(unavailable, reason='invalid_snapshot')
        raw = json.loads(payload)
        if not isinstance(raw, dict) or raw.get('schema_version') != 1:
            return dict(unavailable, reason='invalid_snapshot')
        now = time.time()
        updated = _number(raw.get('updated_at'))
        if updated is None or updated > now + 5:
            return dict(unavailable, reason='invalid_snapshot')
        age = max(0, now - updated)
        snapshot = {
            'status': 'fresh' if age <= 10 else 'stale',
            'state': 'ready', 'updated_at': updated, 'age_seconds': age,
            'running': raw.get('running') is True,
            'worker_alive': raw.get('worker_alive') is True,
            'last_progress_at': _number(raw.get('last_progress_at')),
            'last_receive_at': _number(raw.get('last_receive_at')) or None,
        }
        for group, fields in {
            'stats': _COUNTERS,
            'queue': ('depth', 'capacity', 'oldest_age_seconds'),
            'spool': ('rows', 'bytes', 'max_rows', 'max_bytes'),
            'retry': ('consecutive_failures', 'next_retry_at'),
            'enrichment': ('depth', 'capacity', 'pending', 'dropped', 'completed'),
        }.items():
            data = raw.get(group)
            data = data if isinstance(data, dict) else {}
            snapshot[group] = {key: _number(data.get(key), 0) for key in fields}
        # Older receivers named every DB batch delivery a retry. Preserve the
        # useful total while marking actual retries unknown, never as zero.
        raw_stats = raw.get('stats')
        raw_stats = raw_stats if isinstance(raw_stats, dict) else {}
        if _number(raw_stats.get('delivery_attempts')) is None:
            snapshot['stats']['delivery_attempts'] = _number(raw_stats.get('retry_attempts'))
            snapshot['stats']['retry_attempts'] = None
        spool = raw.get('spool')
        snapshot['spool']['failed'] = isinstance(spool, dict) and spool.get('failed') is True
        for field in ('stored_rows', 'ack_pending_rows', 'ack_pending_bytes', 'ack_pending_age_seconds'):
            snapshot['spool'][field] = _number(spool.get(field)) if isinstance(spool, dict) else None
        _performance_snapshot(raw, snapshot, now)
        if 'feeds' in raw:
            snapshot['feeds'] = public_feeds(raw['feeds'], elapsed=age, fresh=snapshot['status'] == 'fresh')
        providers = raw.get('providers')
        providers = providers if isinstance(providers, dict) else {}
        snapshot['providers'] = {}
        for name in _PROVIDER_NAMES:
            value = providers.get(name)
            value = value if isinstance(value, dict) else {}
            state = value.get('status')
            # Stale configuration cannot establish current provider readiness.
            snapshot['providers'][name] = {
                'status': state if state in _PROVIDER_STATES and age <= 10 else 'pending',
                'last_success_at': _number(value.get('last_success_at')),
                'last_error_at': _number(value.get('last_error_at')),
            }
        progress = snapshot['last_progress_at']
        snapshot['progress_age_seconds'] = max(0, now - progress) if progress else None
        snapshot['receive_age_seconds'] = max(0, now - snapshot['last_receive_at']) if snapshot['last_receive_at'] else None
        snapshot['state'] = receiver_state(snapshot, now)
        # Recompute from allowlisted evidence; never trust producer reason text.
        snapshot['collection'] = collection_state(snapshot, now)
        return snapshot
    except FileNotFoundError:
        return dict(unavailable, reason='not_started')
    except (OSError, ValueError, TypeError):
        return dict(unavailable, reason='unreadable_snapshot')


@router.get("/api/health/ingest")
def ingest_health():
    """Ingestion remains observable even when PostgreSQL cannot answer."""
    return read_ingest_health()


class _HealthSettings(dict):
    """Use the existing retention and quota resolvers with one read snapshot."""
    get_config = dict.get


def _database_health(summary):
    conn = get_conn()
    try:
        with conn.cursor() as cur:
            total, oldest, latest, settings = read_health_snapshot(cur)
        detail = {}
        if not summary:
            # Storage and projection checks are optional. Preserve the basic
            # reading even if the database account lacks a diagnostic grant.
            storage = {}
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT pg_database_size(current_database())")
                    storage['db_size_bytes'] = cur.fetchone()[0]
            except Exception:
                conn.rollback()
            detail['storage'] = storage
            detail['dashboard_analytics'] = dashboard_analytics_status(conn)
        conn.commit()
        return total, oldest, latest, _HealthSettings(settings or {}), detail
    except Exception:
        conn.rollback()
        raise
    finally:
        # No lease is needed for file metadata, snapshots or JSON encoding.
        put_conn(conn)


def _maxmind_times():
    last = None
    try:
        mtime = os.path.getmtime('/app/maxmind/GeoLite2-City.mmdb')
        last = datetime.fromtimestamp(mtime, tz=timezone.utc).isoformat()
    except (OSError, ValueError, OverflowError):
        pass
    # geoipupdate runs on Wednesday and Saturday at 07:00 local time.
    now = datetime.now().astimezone()
    today = now.replace(hour=7, minute=0, second=0, microsecond=0)
    for offset in range(8):
        candidate = today + timedelta(days=offset)
        if candidate.weekday() in (2, 5) and candidate > now:
            return last, candidate.isoformat()


def _public_quota(settings):
    # Both sources are shared with a separate writer. Only the documented
    # numeric budget fields and timestamps belong in a public health result.
    try:
        quota = get_abuseipdb_stats(settings)
    except (OSError, ValueError, TypeError, AttributeError):
        # A malformed optional provider snapshot does not make the API offline.
        return None
    if not isinstance(quota, dict):
        return None
    result = {key: _number(quota[key])
              for key in ('limit', 'remaining', 'reset_at', 'paused_until') if key in quota}
    # The receiver persists the reset header as decimal text.
    reset_at = quota.get('reset_at')
    if isinstance(reset_at, str) and re.fullmatch(r'[0-9]{1,16}', reset_at):
        result['reset_at'] = reset_at
    if isinstance(quota.get('quota_reset_pending'), bool):
        result['quota_reset_pending'] = quota['quota_reset_pending']
    updated = quota.get('updated_at')
    if isinstance(updated, str) and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', updated):
        result['updated_at'] = updated
    return result or None


@router.get("/api/health")
def health(summary: bool = False):
    """Check current service state. Summary omits storage and detailed diagnostics."""
    try:
        total, oldest, latest, settings, detail = _database_health(summary)
        if not summary and not is_external_db():
            try:
                usage = shutil.disk_usage('/var/lib/postgresql/data')
                detail['storage'].update(volume_total_bytes=usage.total,
                                         volume_used_bytes=usage.used,
                                         volume_available_bytes=usage.free)
            except OSError as exc:
                logger.warning('Volume usage unavailable (%s)', type(exc).__name__)

        maxmind_last, maxmind_next = _maxmind_times()
        ingestion = read_ingest_health()
        providers = ingestion['providers']
        if summary:
            rollup = _mapping(ingestion.get('writes')).get('rollup_enabled')
            ingestion = {key: ingestion[key] for key in (
                'status', 'state', 'updated_at', 'age_seconds', 'reason', 'collection', 'stats'
            ) if key in ingestion}
            if type(rollup) is bool:
                ingestion['writes'] = {'rollup_enabled': rollup}
        return {
            **detail,
            'ingestion': ingestion,
            'providers': providers,
            'total_logs_is_estimate': True,
            'status': 'ok',
            'version': APP_VERSION,
            'total_logs': total,
            'oldest_log_at': oldest.isoformat() if oldest else None,
            'latest_log': latest.isoformat() if latest else None,
            'retention_days': Database.resolve_retention_days(settings).general,
            'abuseipdb': _public_quota(settings),
            'maxmind_last_update': maxmind_last,
            'maxmind_next_update': maxmind_next,
        }
    except Exception as exc:
        logger.error("Health check failed (%s)", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Service unavailable") from None
