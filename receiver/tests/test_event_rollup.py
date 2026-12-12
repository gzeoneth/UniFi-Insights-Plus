"""Grouping never crosses an admission, second, or parsed identity boundary."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from event_rollup import EventRollup
from firewall_policy_matcher import parse_firewall_rule, resolve_rule_action
from ingest_queue import RetrySpool
from parsers import parse_log


RULE = 'EXAMPLE-A-10'
STAMP = datetime(2026, 1, 1, 10, 0, 3, tzinfo=timezone.utc)
RAW = ('Jan  1 10:00:03 gateway.example.test kernel: [EXAMPLE-A-10] '
       'IN=br0 OUT=br1 SRC=192.0.2.10 DST=198.51.100.25 PROTO=UDP SPT=5353 DPT=5353')


def event(**overrides):
    row = parse_log(RAW)
    row.update(timestamp=STAMP, ingest_id=str(uuid4()))
    row.update(overrides)
    return row


@pytest.mark.parametrize('value', [None, '', '[]', 'null', 'x', 'true', '"EXAMPLE-A-10"',
                                   '["EXAMPLE-A-10", 5]', '["EXAMPLE-A-10", ""]',
                                   '["EXAMPLE-A-10", "*"]', '["EXAMPLE-A-10", "EXAMPLE-B-11"]',
                                   '["EXAMPLE-A-10 "]', '["EXAMPLE-A-10", "\\n"]'])
def test_disabled_or_malformed_rules_keep_all_events(monkeypatch, value, caplog):
    if value is None:
        monkeypatch.delenv('INGEST_ROLLUP_RULES', raising=False)
    else:
        monkeypatch.setenv('INGEST_ROLLUP_RULES', value)
    grouping = EventRollup.from_env()
    assert not grouping.enabled
    rows = [event(), event()]
    assert grouping.combine(rows) is rows
    assert RULE not in caplog.text


def test_earliest_representative_per_second_and_no_accumulation_between_batches(monkeypatch):
    monkeypatch.setenv('INGEST_ROLLUP_RULES', '["EXAMPLE-A-10"]')
    grouping = EventRollup.from_env()
    early, late = event(), event(timestamp=STAMP + timedelta(milliseconds=999), raw_log=RAW + ' ID=42')
    other = event(timestamp=STAMP + timedelta(seconds=1))
    middle = event(timestamp=STAMP + timedelta(milliseconds=100))
    rows = [late, other, early, middle]
    assert grouping.combine(rows) == [
        {**early, 'occurrence_count': 3, 'last_seen_at': late['timestamp']}, other]
    assert all('occurrence_count' not in row for row in rows)
    assert grouping.combine([early]) == [early]
    assert grouping.combine([middle, late])[0]['occurrence_count'] == 2


@pytest.mark.parametrize('changes', [
    {'log_type': 'dns'}, {'source': 'import'}, {'rule_action': 'block'}, {'rule_action': None},
    {'rule_action': 'redirect'}, {'direction': 'nat'}, {'event_source': 'ips'},
    {'rule_desc': 'Block'}, {'rule_desc': 'Allow then Reject'}, {'rule_desc': 'DROP test'},
    {'rule_desc': 'Allow_Denied'}, {'raw_log': RAW + ' DESCR="Blocked"'},
    {'ips_signature_id': ''}, {'ips_severity': 0}, {'ips_risk': 'high'}, {'event_name': 'Threat'},
    {'raw_log': RAW + ' CEF:0|Example|Gateway|1|200|Threat Detected|7|act=allowed'},
    {'threat_categories': ['example']}, {'threat_score': 1}, {'abuse_is_tor': True},
    {'src_ip': None}, {'dst_ip': None}, {'dst_port': None}, {'src_port': 0},
    {'protocol': 'tcp'}, {'interface_in': None}, {'interface_out': None}, {'hostname': None},
    {'timestamp': STAMP.replace(tzinfo=None)}, {'timestamp': 'unparsed'}, {'raw_log': None},
    {'occurrence_count': 2}, {'last_seen_at': STAMP}, {'detail': {'label': 'example'}},
])
def test_never_group_protected_incomplete_or_unsupported_events(changes):
    rows = [event(**changes), event(**changes)]
    assert EventRollup([RULE]).combine(rows) == rows


@pytest.mark.parametrize('changes', [
    {'hostname': 'other.example.test'}, {'rule_desc': 'Another rule'}, {'interface_in': 'br2'},
    {'src_ip': '192.0.2.11'}, {'dst_ip': '198.51.100.30'}, {'src_port': 5354},
    {'dst_port': 5354}, {'src_device_name': 'Example'}, {'direction': 'outbound'},
])
def test_other_parsed_fields_are_part_of_the_group(changes):
    rows = [event(), event(**changes)]
    assert EventRollup([RULE]).combine(rows) == rows


@pytest.mark.parametrize('name', ['Example', 'EXAMPLE-B-10', 'EXAMPLE-D-10', 'EXAMPLE-R-10',
                                  'EXAMPLE_ZONE-10', 'EXAMPLE-DNAT-A-10'])
def test_no_guessing_from_descriptions_or_unrecognized_rules(name):
    rows = [event(rule_name=name, rule_desc='Allow', rule_action='allow') for _ in range(2)]
    assert EventRollup([name]).combine(rows) == rows


def test_exact_name_no_wildcards_or_case_folding():
    rows = [event(), event()]
    assert EventRollup(['*', 'example-a-10', 'EXAMPLE-A-1']).combine(rows) == rows


def test_only_selected_udp_zone_rules_require_policy_confirmation():
    grouping = EventRollup([RULE, 'EXAMPLE_ZONE-10'])
    assert grouping.needs_policy(event(rule_name='EXAMPLE_ZONE-10'))
    assert not grouping.needs_policy(event(rule_name='EXAMPLE_ZONE-10', protocol='tcp'))
    assert not grouping.needs_policy(event(rule_name='EXAMPLE_ZONE-20'))
    assert not grouping.needs_policy(event())


@pytest.mark.parametrize('policies,verified', [
    ([{}], True), ([{}, {}], False), ([{}, {'action': {'type': 'BLOCK'}}], False),
    ([{'enabled': False}], False), ([{'loggingEnabled': False}], False),
    ([{'loggingEnabled': None}], False), ([{'name': 'Block unmatched'}], False),
    ([], False),
])
def test_zone_permit_needs_unique_policy_evidence(monkeypatch, policies, verified):
    name = 'EXAMPLE_ZONE-10'
    parsed = parse_firewall_rule(name, 'Allow')
    snapshot = {
        'zone_data': {'zone_map': [
            {'zone_name': 'Example', 'zone_id': 'one', 'interfaces': [{'interface': 'br0'}]},
            {'zone_name': 'Zone', 'zone_id': 'two', 'interfaces': [{'interface': 'br1'}]},
        ]},
        'policies': [{'source': {'zoneId': 'one'}, 'destination': {'zoneId': 'two'},
                      'index': 10, 'action': {'type': 'ALLOW'}, 'enabled': True,
                      'loggingEnabled': True, **props} for props in policies],
    }
    monkeypatch.setattr('firewall_policy_matcher._get_snapshot', lambda *args, **kwargs: snapshot)
    assert resolve_rule_action(parsed, object(), 'br0', 'br1',
                               cached_only=True, verify_permit=True) == 'allow'
    assert bool(parsed.get('unique_permit')) == verified
    rows = [event(rule_name=name, _policy_permit=verified) for _ in range(2)]
    output = EventRollup([name]).combine(rows)
    assert len(output) == (1 if verified else 2)
    assert all('_policy_permit' not in row for row in output)


def test_replay_preserves_first_id_count_and_last_time(tmp_path):
    path = tmp_path / 'spool.sqlite3'
    early, late = event(), event(timestamp=STAMP + timedelta(milliseconds=800))
    grouped = EventRollup([RULE]).combine([early, late])
    spool = RetrySpool(path)
    assert spool.stage(grouped) == (grouped, 0)
    spool.close()
    spool = RetrySpool(path)
    try:
        replay, = spool.due(10)
        assert replay['occurrence_count'] == 2
        assert replay['ingest_id'] == early['ingest_id']
        assert replay['timestamp'] == STAMP.isoformat()
        assert replay['last_seen_at'] == late['timestamp'].isoformat()
        assert replay['raw_log'] == early['raw_log']
    finally:
        spool.close()
