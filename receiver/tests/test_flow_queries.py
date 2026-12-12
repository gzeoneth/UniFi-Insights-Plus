"""SQL scope and equivalence checks for the Flow aggregates."""

import csv
from datetime import datetime, timezone
import io
import json
from unittest.mock import Mock

import pytest

import aggregate_source
from flow_queries import FlowScope, graph_query
from tests.test_dashboard_store_postgres import dashboard_store_db  # noqa: F401
from tests.test_flow_exclusions import _load_flows

CUTOFF = '2026-01-12T10:00:00Z'
PATHS = ('/api/flows/graph', '/api/flows/zone-matrix',
         '/api/stats/ip-pairs', '/api/stats/ip-pairs/csv')
EXCLUDE = [{'conditions': [{'field': 'rule_name_exact', 'operator': 'include',
                            'value': 'Example rule'}]}]


def scope(**options):
    params = dict(log_type='firewall', time_range=None, time_from=CUTOFF,
                  time_to=None, direction=None, rule_action=None,
                  filter_rules=None, exclude_groups=None)
    return FlowScope(**{**params, **options})


@pytest.mark.parametrize('options', [
    {'time_from': '2026-01-12T10:00:00'},
    {'time_from': '2026-01-12T10:00:00.1234567+01:00'},
    {'dst_port': '443'},
    {'service': 'Example'},
    {'filter_rules': [{'field': 'src_ip', 'operator': 'include', 'value': '192.0.2.2'}]},
    {'filter_rules': [{'field': 'search', 'operator': 'include', 'value': 'Synthetic'}]},
    {'exclude_groups': [{'conditions': [{'field': 'device', 'operator': 'missing'}]}]},
])
def test_uncovered_or_indexed_cases_use_raw_without_probing(monkeypatch, options):
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', 'true')
    cur = Mock()
    assert scope(**options).resolve(cur)[0] == 'logs'
    cur.execute.assert_not_called()


def test_coverage_uses_exact_preset_cutoff_for_queries_and_security_rules(monkeypatch):
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', 'true')
    choose = Mock(return_value=('dashboard_events', None))
    monkeypatch.setattr(aggregate_source, 'choose_dashboard_source', choose)
    query = scope(time_range='24h', time_from=None, exclude_groups=EXCLUDE,
                  filter_rules=[{'field': 'security_event', 'operator': 'missing'}])
    cur = Mock()
    source, where, params = query.resolve(cur)
    assert source == 'dashboard_events'
    assert 'raw_log' in query.raw[0] and 'raw_log' not in where
    assert where.count('security_cef') == where.count('security_ips') == 2
    assert params == query.raw[1]
    assert query.cutoff.tzinfo and query.cutoff in params
    choose.assert_called_once_with(cur, query.cutoff, EXCLUDE)


def test_non_utc_coverage_uses_instant_and_preserves_input(monkeypatch):
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', 'true')
    choose = Mock(return_value=('dashboard_events', None))
    monkeypatch.setattr(aggregate_source, 'choose_dashboard_source', choose)
    lower = '2026-01-12T11:00:00+01:00'
    cur = Mock()
    assert lower in scope(time_from=lower).resolve(cur)[2]
    choose.assert_called_once_with(cur, datetime(2026, 1, 12, 10, tzinfo=timezone.utc), None)


def test_graph_select_and_source_allowlist():
    with pytest.raises(KeyError):
        graph_query(['src_ip', 'unknown', 'dst_ip'], 'TRUE')
    with pytest.raises(ValueError):
        graph_query(['src_ip', 'dst_port', 'dst_ip'], 'TRUE', source='not_a_table')


def test_real_projection_coverage_and_fallback_across_flow_endpoints(
        dashboard_store_db, monkeypatch):
    db = dashboard_store_db
    db.add()
    db.add(event_source='unifi_ips')
    db.add(raw_log='CEF:0|Example|Gateway|1|200|Threat Detected|7|test')
    db.add(rule_name='Keep', dst_ip='2001:db8::8')
    db.install()
    client, _, _ = _load_flows(monkeypatch, db.connect())
    params = {'time_from': CUTOFF, 'exclude_groups': json.dumps(EXCLUDE),
              'filter_rules': json.dumps([{'field': 'protocol', 'operator': 'include',
                                           'value': 'tcp'}])}

    def fetch():
        rows = []
        for path in PATHS:
            response = client.get(path, params=params)
            assert response.status_code == 200, path
            if path.endswith('/csv'):
                rows.append(list(csv.DictReader(io.StringIO(response.text))))
            else:
                rows.append(response.json())
        return rows

    # An installed but empty store cannot answer the historical request.
    monkeypatch.setenv('DASHBOARD_ANALYTICS_ENABLED', 'true')
    selected = []
    actual_choose = aggregate_source.choose_dashboard_source

    def capture(*args):
        result = actual_choose(*args)
        selected.append(result[0])
        return result

    monkeypatch.setattr(aggregate_source, 'choose_dashboard_source', capture)
    raw = fetch()
    assert selected == ['logs'] * len(PATHS)
    assert raw[1]['cells'][0]['total'] == 3
    assert [r['total_count'] for r in raw[2]['pairs']] == [2, 1]
    assert [r['allow_count'] for r in raw[3]] == ['2', '1']

    db.finish()
    selected.clear()
    assert fetch() == raw
    assert selected == ['dashboard_events'] * len(PATHS)

    params['filter_rules'] = json.dumps([{'field': 'security_event', 'operator': 'present'}])
    assert fetch()[1]['cells'][0]['total'] == 2
    params['filter_rules'] = json.dumps([{'field': 'search', 'operator': 'include',
                                         'value': 'Synthetic'}])
    selected.clear()
    assert fetch()[1]['cells'][0]['total'] == 2
    assert not selected


def test_host_detail_reads_summary_and_ports_in_one_snapshot(dashboard_store_db, monkeypatch):
    db = dashboard_store_db
    db.add(dst_port=443)
    client, module, _ = _load_flows(monkeypatch, db.connect())
    # Commit a new event through a second connection between the aggregated
    # host statement and the port scan, with no sleeps or timing assumptions.
    after_summary = Mock(side_effect=lambda _db: db.add(dst_port=80))
    monkeypatch.setattr(module, 'load_identity_config', after_summary)
    params = {'time_from': CUTOFF, 'ip': '192.0.2.10'}
    response = client.get('/api/flows/host-detail', params=params)
    after_summary.assert_called_once()
    assert response.status_code == 200
    assert response.json()['summary']['total_events'] == 1
    assert [r['dst_port'] for r in response.json()['ports']] == [443]
    assert db.execute('SELECT COUNT(*) FROM logs') == [(2,)]
