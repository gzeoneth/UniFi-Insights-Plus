"""Bounded, process-local receiver write measurements and delivery policy."""

import os
from threading import Lock


class WriteMetrics:
    """Record only acknowledged database transactions, never event payloads."""

    def __init__(self):
        self._lock = Lock()
        self._commits = self._wal_rows = self._wal_bytes = 0
        self._total = 0.0
        self._last = self._maximum = None

    def record(self, result):
        elapsed = getattr(result, 'commit_ms', None)
        wal = getattr(result, 'wal_bytes', None)
        if elapsed is None:
            return
        with self._lock:
            self._commits += 1
            self._total += elapsed
            self._last = elapsed
            self._maximum = max(self._maximum or 0, elapsed)
            if wal is not None and result.inserted:
                self._wal_rows += result.inserted
                self._wal_bytes += wal

    def snapshot(self):
        with self._lock:
            return {
                'commit_count': self._commits,
                'commit_mean_ms': self._total / self._commits if self._commits else None,
                'commit_last_ms': self._last,
                'commit_max_ms': self._maximum,
                'wal_bytes_per_row': self._wal_bytes / self._wal_rows if self._wal_rows else None,
                'wal_rows': self._wal_rows,
            }


class DeliveryWindow:
    """Extend only a partial durable batch after sustained slow commits."""

    def __init__(self):
        self.enabled = os.getenv('INGEST_ADAPTIVE_DELIVERY', 'true').strip().lower() in (
            '1', 'true', 'yes', 'on')
        self._extended = False
        self._slow = self._fast = 0

    def interval(self, base):
        return min(base * 1.5, base + 1, 5.0) if self._extended else base

    def observe(self, commit_ms, *, partial, failed):
        if not self.enabled:
            return
        # Backlogs and failures should drain immediately when eligible. Never
        # extend a configured subsecond interval by more than half its value.
        if failed or not partial or commit_ms is None:
            self._extended = False
            self._slow = self._fast = 0
            return
        self._slow = self._slow + 1 if commit_ms >= 250 else 0
        self._fast = self._fast + 1 if commit_ms < 100 else 0
        if self._slow >= 3:
            self._extended = True
            self._slow = 0
        if self._fast >= 4:
            self._extended = False
            self._fast = 0
