"""Opt-in grouping of identical parsed UDP permits in one staging batch.

Each stored row represents the earliest matching event, including its original
raw message and replay ID. A group retains the count and time of its last event.
There is no cross-batch state and no extra admission delay.
"""

from datetime import datetime, timezone
import json
import logging
import os

from firewall_policy_matcher import has_non_permit_hint, parse_firewall_rule


logger = logging.getLogger(__name__)
_DISTINCT = {'timestamp', 'ingest_id', 'raw_log'}
_REQUIRED = ('hostname', 'interface_in', 'interface_out', 'src_ip', 'dst_ip', 'ingest_id')
_PROTECTED = ('event_source', 'event_id', 'event_name', 'occurrence_count', 'last_seen_at',
              'dhcp_event', 'wifi_event', 'dns_query', 'dns_type', 'dns_answer')


class EventRollup:
    def __init__(self, rules=()):
        # Unknown references can be labeled "allow" for backwards
        # compatibility. Only explicit legacy actions or confirmed zone
        # actions may group, never a fallback or an editable description.
        self._legacy, self._zones = set(), set()
        for name in rules:
            parsed = parse_firewall_rule(name)
            if parsed and parsed['resolved_action'] == 'allow':
                self._legacy.add(name)
            elif parsed and parsed['format'] == 'zone_index':
                self._zones.add(name)

    @property
    def enabled(self):
        return bool(self._legacy or self._zones)

    def needs_policy(self, row):
        return bool(self._zones and row.get('protocol') == 'udp'
                    and row.get('rule_name') in self._zones)

    @classmethod
    def from_env(cls):
        config = os.getenv('INGEST_ROLLUP_RULES', '')
        if not config.strip():
            return cls()
        try:
            rules = json.loads(config)
            if (not isinstance(rules, list) or len(rules) > 256
                    or any(not isinstance(name, str) or not 1 <= len(name) <= 100
                           or name != name.strip() or not name.isprintable() for name in rules)):
                raise ValueError
            grouping = cls(rules)
            if set(rules) != grouping._legacy | grouping._zones:
                raise ValueError
            return grouping
        except (ValueError, RecursionError):
            logger.warning('Invalid INGEST_ROLLUP_RULES. Keeping individual events.')
            return cls()

    def _key(self, row, policy_permit):
        rule = row.get('rule_name')
        if (not isinstance(rule, str)
                or not (rule in self._legacy or (rule in self._zones and policy_permit is True))
                or row.get('log_type') != 'firewall' or row.get('source') != 'syslog'
                or row.get('rule_action') != 'allow' or row.get('protocol') != 'udp'
                or row.get('direction') not in ('inbound', 'outbound', 'inter_vlan', 'local', 'vpn')):
            return None
        if (any(not row.get(field) for field in _REQUIRED)
                or any(type(port) is not int or not 1 <= port <= 65535
                       for port in (row.get('src_port'), row.get('dst_port')))
                or any(row.get(field) is not None for field in _PROTECTED)
                or any(k.startswith(('ips_', 'threat_', 'abuse_')) and v is not None
                       for k, v in row.items())):
            return None
        raw = row.get('raw_log')
        stamp = row.get('timestamp')
        if (not isinstance(raw, str) or not raw or 'cef:' in raw.lower() or '\x00' in raw
                or has_non_permit_hint(row.get('rule_desc')) or has_non_permit_hint(raw)
                or not isinstance(stamp, datetime) or stamp.tzinfo is None):
            return None
        try:
            bucket = stamp.astimezone(timezone.utc).replace(microsecond=0)
            # New parsed attributes automatically participate. Unexpected
            # structured enrichment stays individual rather than being ignored.
            return bucket, frozenset((k, v) for k, v in row.items() if k not in _DISTINCT)
        except (TypeError, ValueError, OverflowError):
            return None

    def combine(self, rows):
        if not self.enabled:
            return rows
        result, positions = [], {}
        for row in rows:
            policy_permit = row.get('_policy_permit')
            if '_policy_permit' in row:
                row = row.copy()
                del row['_policy_permit']
            key = self._key(row, policy_permit)
            if key is None:
                result.append(row)
            elif key not in positions:
                positions[key] = len(result)
                result.append(row)
            else:
                index = positions[key]
                group = result[index]
                first = min(group, row, key=lambda item: item['timestamp'])
                result[index] = dict(first, occurrence_count=group.get('occurrence_count', 1) + 1,
                                     last_seen_at=max(group.get('last_seen_at', group['timestamp']),
                                                      row['timestamp']))
        return result
