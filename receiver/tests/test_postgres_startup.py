"""Startup retries use a simulated clock and synthetic libpq responses."""

import logging
from unittest.mock import MagicMock

import psycopg2
import pytest

import db


@pytest.fixture
def startup(monkeypatch, caplog):
    clock = MagicMock()
    clock.monotonic.return_value = 10.0

    def advance(delay):
        clock.monotonic.return_value += delay

    clock.sleep.side_effect = advance
    monkeypatch.setattr(db, 'time', clock)
    connect = MagicMock()
    monkeypatch.setattr(db.psycopg2, 'connect', connect)
    caplog.set_level(logging.INFO, logger=db.__name__)
    return connect, clock


def failure(message):
    return psycopg2.OperationalError(f'connection to example-target failed: FATAL:  {message}')


@pytest.mark.parametrize('host', ['127.0.0.1', 'postgres.example'])
def test_long_startup_reuses_target_and_bounds_progress_messages(host, startup, caplog):
    connect, clock = startup
    ready = MagicMock()
    connect.side_effect = [failure('the database system is starting up') for _ in range(65)] + [ready]
    params = {'host': host, 'sslmode': 'verify-full', 'connect_timeout': 10}
    db.wait_for_postgres(params)
    assert connect.call_count == 66
    assert all(call.kwargs == params for call in connect.call_args_list)
    ready.close.assert_called_once_with()
    delays = [call.args[0] for call in clock.sleep.call_args_list]
    assert delays == [2, 4, 8] + [10] * 62
    progress = [line for line in caplog.messages if 'recovery in progress' in line]
    assert len(progress) == 21
    assert 'Waited 0s' in progress[0] and 'Waited 34s' in progress[1]
    assert 'ready after 634s' in caplog.messages[-1]
    assert 'example-target' not in caplog.text
    assert host not in caplog.text


def test_recovery_transitions_do_not_exhaust_or_reset_normal_budget(startup, caplog):
    connect, clock = startup
    connect.side_effect = [
        failure('connection refused'),
        failure('the database system is in recovery mode'),
        failure('the database system is not yet accepting connections'),
        failure('connection refused'),
    ]
    with pytest.raises(SystemExit) as stopped:
        db.wait_for_postgres({}, max_retries=2)
    assert stopped.value.code == 1
    assert connect.call_count == 4
    assert 'not available after 2 retries' in caplog.text
    assert 'example-target' not in caplog.text


@pytest.mark.parametrize('reason', ['the database system is shutting down', 'authentication failed',
                                    'connection refused', 'not accepting connections'])
def test_nonrecovery_failures_remain_finite(startup, caplog, reason):
    connect, clock = startup
    connect.side_effect = failure(reason)
    with pytest.raises(SystemExit) as stopped:
        db.wait_for_postgres({}, max_retries=3, delay=1)
    assert stopped.value.code == 1
    assert connect.call_count == 3
    assert [call.args[0] for call in clock.sleep.call_args_list] == [1, 1, 1]
    assert 'example-target' not in caplog.text and reason not in caplog.text
    assert 'recovery in progress' not in caplog.text


def test_ready_immediately(startup):
    connect, clock = startup
    db.wait_for_postgres({})
    connect.return_value.close.assert_called_once_with()
    clock.sleep.assert_not_called()


def test_shutdown_allows_checkpoint_after_clients_stop():
    from configparser import ConfigParser
    from pathlib import Path
    import re

    root = Path(__file__).resolve().parents[2]
    config = ConfigParser(interpolation=None)
    config.read(root / 'supervisord.conf')
    postgres = config['program:postgresql']
    assert postgres['stopsignal'] == 'INT'
    assert postgres.getint('stopwaitsecs') >= 300
    for program in ('api', 'receiver', 'cron'):
        assert config['program:' + program].getint('priority') > postgres.getint('priority')
    # Supervisor stops the programs in reverse order, one priority at a time.
    budget = sum(config[name].getint('stopwaitsecs', 10) for name in config
                 if name.startswith('program:'))
    compose = (root / 'compose.gzeon.yml').read_text()
    grace = re.search(r'stop_grace_period: (\d+)m', compose)
    assert grace and int(grace.group(1)) * 60 > budget
