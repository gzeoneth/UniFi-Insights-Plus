"""Per-sender firewall freshness. No addresses or message content in snapshots."""

from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
import logging
import math
import os
import time
import uuid


logger = logging.getLogger('receiver.feeds')
MAX_FEEDS = 16
MAX_SECONDS = 86400
AGE_FIELDS = ('packet_age_seconds', 'firewall_age_seconds', 'stored_age_seconds')
FEED_ALERTS = {'silent': 'feed_silent', 'no_firewall': 'feed_no_firewall',
               'delayed': 'feed_delayed'}


def _seconds(env, key, default):
    value = int(env.get(key, str(default)).strip())
    if not 0 <= value <= MAX_SECONDS:
        raise ValueError
    return value


def _addresses(value):
    if not value.strip():
        return []
    if len(value) > 1024 or value.count(',') >= MAX_FEEDS or '%' in value:
        raise ValueError
    result = []
    for part in value.split(','):
        address = ip_address(part.strip())
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        if address in result or address.is_unspecified or address.is_multicast:
            raise ValueError
        result.append(address)
    return result


def _source_state(ages, timeout, warming):
    # Silence wins over downstream symptoms. A valid but old event cannot
    # keep storage healthy indefinitely just because replay is progressing.
    for age, state in zip(ages, ('silent', 'no_firewall', 'delayed'), strict=True):
        if age is None or age >= timeout:
            return 'waiting' if warming else state
    return 'healthy'


def _valid_age(value):
    return type(value) in (float, int) and 0 <= value <= 1e12 and math.isfinite(value)


def public_feeds(raw, elapsed=0, fresh=True):
    """Rebuild and classify the small allowlisted section at read time.

    The API and the receiver use the same thresholds. Never relay arbitrary
    keys, supplied state labels, addresses or even slot numbers from disk.
    """
    invalid = {'mode': 'invalid', 'sources': []}
    if not isinstance(raw, dict):
        return invalid
    mode = raw.get('mode')
    if mode == 'disabled':
        return {'mode': 'disabled', 'sources': []}
    timeout, grace = raw.get('timeout_seconds'), raw.get('grace_seconds')
    uptime, sources = raw.get('uptime_seconds'), raw.get('sources')
    if (mode not in ('all', 'configured')
            or type(timeout) is not int or not 1 <= timeout <= MAX_SECONDS
            or type(grace) is not int or not 0 <= grace <= MAX_SECONDS
            or not _valid_age(uptime) or not isinstance(sources, list)
            or not 1 <= len(sources) <= MAX_FEEDS or (mode == 'all' and len(sources) != 1)):
        return invalid
    clean = []
    for slot, source in enumerate(sources, 1):
        if not isinstance(source, dict):
            return invalid
        ages = []
        for key in AGE_FIELDS:
            if key not in source or (source[key] is not None and not _valid_age(source[key])):
                return invalid
            ages.append(source[key] + elapsed if source[key] is not None else None)
        state = _source_state(ages, timeout, uptime + elapsed < grace) if fresh else 'unknown'
        gap = source.get('max_firewall_gap_seconds')
        clean.append(dict(zip(AGE_FIELDS, ages), slot=slot, state=state,
                          max_firewall_gap_seconds=gap if _valid_age(gap) else None))
    return dict(mode=mode, timeout_seconds=timeout, grace_seconds=grace,
                uptime_seconds=uptime + elapsed, sources=clean)


@dataclass
class _Feed:
    # Each timestamp has one writer (socket, parser, delivery respectively).
    tag: str
    packet: float | None = None
    firewall: float | None = None
    stored: float | None = None
    longest_gap: float | None = None


class FeedMonitor:
    """Fixed-size slots. Never allocate sender state on the UDP input path."""

    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.started = time.monotonic()
        self._feeds = []
        self._by_sender = {}
        self._by_tag = {}
        self._alerts = {}
        try:
            self.timeout = _seconds(env, 'INGEST_FEED_TIMEOUT_SECONDS', 60)
            if not self.timeout:
                self.mode = 'disabled'
                return
            self.grace = _seconds(env, 'INGEST_FEED_GRACE_SECONDS', 120)
            expected = _addresses(env.get('INGEST_EXPECTED_GATEWAYS', ''))
        except ValueError:
            self.mode = 'invalid'
            logger.warning('Invalid feed monitoring settings. Ingestion continues without feed tracking.')
            return
        self.mode = 'configured' if expected else 'all'
        if not expected:
            self._feeds.append(_Feed(''))
            return
        # A restart can reorder the list. Never credit a prior run's spool
        # records to a newly assigned slot. No IP or host label is persisted.
        run = uuid.uuid4().hex[:16]
        for i, address in enumerate(expected):
            feed = _Feed(f'{run}.{i}')
            self._feeds.append(feed)
            self._by_tag[feed.tag] = feed
            self._by_sender[str(address)] = feed
            if address.version == 4:
                self._by_sender['::ffff:' + str(address)] = feed

    def _sender(self, addr):
        if self.mode == 'all':
            return self._feeds[0]
        return self._by_sender.get(addr[0]) if self._by_sender else None

    def received(self, addr, received_at):
        feed = self._sender(addr)
        if feed is not None:
            feed.packet = received_at

    def parsed(self, addr, received_at, row):
        if row.get('log_type') != 'firewall':
            return
        feed = self._sender(addr)
        if feed is not None:
            if feed.firewall is not None:
                feed.longest_gap = max(feed.longest_gap or 0, received_at - feed.firewall)
            feed.firewall = received_at
            if feed.tag:
                # Only on configured feeds. Included in the grouping key and
                # the temporary queue, never in PostgreSQL or public status.
                row['_feed_tag'] = feed.tag

    def committed(self, rows, result=None):
        """Credit only acknowledged rows, including successful parts of a split batch."""
        if not self._feeds:
            return
        excluded = None
        if result is not None and (result.dropped or result.retryable):
            excluded = {row['ingest_id'] for row in result.retryable}
            excluded.update(getattr(result, 'dropped_ingest_ids', ()))
            # An older or ambiguous result cannot identify the successful rows.
            if (len(excluded) != result.dropped + len(result.retryable)
                    or not excluded.issubset({row['ingest_id'] for row in rows})):
                return
        now = time.time()
        for row in rows:
            if row.get('log_type') != 'firewall' or (excluded and row['ingest_id'] in excluded):
                continue
            tag = row.get('_feed_tag')
            feed = self._feeds[0] if self.mode == 'all' else (
                self._by_tag.get(tag) if isinstance(tag, str) else None)
            if feed is None:
                continue
            stamp = row.get('last_seen_at') or row.get('timestamp')
            try:
                if isinstance(stamp, str):
                    stamp = datetime.fromisoformat(stamp)
                if not isinstance(stamp, datetime) or stamp.tzinfo is None:
                    continue
                event = stamp.timestamp()
            except (ValueError, OverflowError, OSError):
                continue
            if event <= now + 5 and (feed.stored is None or event > feed.stored):
                feed.stored = min(now, event)

    def snapshot(self):
        if not self._feeds:
            return {'mode': self.mode, 'sources': []}
        now = time.time()
        def age(stamp):
            return None if stamp is None else max(0, now - stamp)

        rows = [dict(packet_age_seconds=age(feed.packet), firewall_age_seconds=age(feed.firewall),
                     stored_age_seconds=age(feed.stored), max_firewall_gap_seconds=feed.longest_gap)
                for feed in self._feeds]
        return public_feeds(dict(mode=self.mode, timeout_seconds=self.timeout,
                                 grace_seconds=self.grace, sources=rows,
                                 uptime_seconds=max(0, time.monotonic() - self.started)))

    def log_changes(self, snapshot):
        """Log a warning once per transition and log recovery once."""
        for source in snapshot['sources']:
            slot, state = source['slot'], source['state']
            if self._alerts.get(slot) == state:
                continue
            if state in FEED_ALERTS:
                logger.warning('Firewall feed %d: %s', slot, state)
                self._alerts[slot] = state
            elif state == 'healthy' and self._alerts.pop(slot, None):
                logger.info('Firewall feed %d recovered', slot)
