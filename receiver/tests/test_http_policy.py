"""Ordinary browser, export and error responses must preserve data boundaries."""

import logging

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.testclient import TestClient
import pytest
from uvicorn.logging import AccessFormatter

from http_policy import AccessLogFilter, ResponsePolicy
from tests.test_request_auth import auth_stack, TOKEN
from ui_assets import UIAssets


def test_header_policy_preserves_embedding_and_static_cache(tmp_path):
    app = FastAPI()
    app.add_middleware(ResponsePolicy)
    (tmp_path / 'bundle-1234abcd.js').write_text('const example = true')
    app.mount('/assets', UIAssets(directory=tmp_path))

    @app.get('/')
    def page():
        return HTMLResponse('<title>Example</title>', headers={'Cache-Control': 'no-cache'})

    with TestClient(app) as client:
        shell = client.get('/')
        assert shell.headers['Cache-Control'] == 'no-cache'
        assert shell.headers['Referrer-Policy'] == 'no-referrer'
        assert 'object-src' in shell.headers['Content-Security-Policy']
        assert 'frame-ancestors' not in shell.headers['Content-Security-Policy']
        assert 'x-frame-options' not in shell.headers
        assert 'camera=()' in shell.headers['Permissions-Policy']
        asset = client.get('/assets/bundle-1234abcd.js')
        assert 'immutable' in asset.headers['Cache-Control']
        assert asset.headers['X-Content-Type-Options'] == 'nosniff'
        assert 'Accept-Encoding' in asset.headers['Vary']
        assert asset.text == 'const example = true'


def test_api_download_and_denial_preserve_cors_and_no_store(auth_stack):
    api, *_ = auth_stack

    @api.app.get('/api/export')
    def export():
        return StreamingResponse(iter(['index\n', '1\n']), media_type='text/csv',
                                 headers={'Content-Disposition': 'attachment; filename=events.csv'})

    with TestClient(api.app, base_url='https://insights.example') as client:
        headers = {'Origin': 'https://insights.example'}
        denied = client.get('/api/export', headers=headers)
        assert denied.status_code == 401
        assert denied.headers['Cache-Control'] == 'private, no-store'
        assert denied.headers['Access-Control-Allow-Origin'] == headers['Origin']
        assert denied.headers['Access-Control-Allow-Credentials'] == 'true'
        assert 'Origin' in denied.headers['Vary']
        preflight = client.options('/api/export', headers=headers)
        assert preflight.status_code == 204
        assert 'Origin' in preflight.headers['Vary']
        auth_stack[4]['permissions'].append('logs.read')
        allowed = client.get('/api/export', headers={'Authorization': 'Bearer ' + TOKEN})
        assert allowed.text == 'index\n1\n'
        assert 'attachment' in allowed.headers['content-disposition']
        assert allowed.headers['Cache-Control'] == 'private, no-store'
        assert 'server-timing' in allowed.headers
        assert 'server-timing' not in denied.headers


def test_validation_reports_location_without_echoing_input(auth_stack):
    api, *_ = auth_stack

    @api.app.get('/api/system/summary')
    def summary(limit: int):
        return {'limit': limit}

    with TestClient(api.app) as client:
        response = client.get('/api/system/summary', params={'limit': 'example-input'},
                              headers={'Authorization': 'Bearer ' + TOKEN})
        assert response.status_code == 422
        assert response.headers['Cache-Control'] == 'private, no-store'
        assert 'example-input' not in response.text
        error = response.json()['detail'][0]
        assert error['loc'] == ['query', 'limit']
        assert set(error) == {'type', 'loc', 'msg'}


@pytest.mark.parametrize('url, expected', [
    ('/api/stats/charts?search=example-input', '/api/stats/charts'),
    ('/api/logs/4123?search=example-input', '/api/logs/{ident}'),
    ('/api/unknown/4123', '/api/*'),
    ('/assets/example-input.svg', '/assets/*'),
])
def test_access_messages_keep_route_labels_only(url, expected):
    app = FastAPI()

    @app.get('/api/stats/charts')
    def charts():
        return {}

    @app.get('/api/logs/{ident}')
    def detail(ident):
        return {'id': ident}

    record = logging.LogRecord('uvicorn.access', logging.INFO, '', 0,
                               '%s - "%s %s HTTP/%s" %d',
                               ('192.0.2.1', 'GET', url, '1.1', 200), None)
    assert AccessLogFilter(app.routes).filter(record)
    formatted = AccessFormatter('%(client_addr)s %(request_line)s %(status_code)s',
                                use_colors=False).format(record)
    assert formatted == f'- GET {expected} HTTP/1.1 200 OK'
    assert 'example-input' not in record.getMessage()


def test_access_filter_keeps_poll_failures_visible():
    app = FastAPI()

    @app.get('/api/health')
    def health():
        return {}

    def record(code):
        return logging.LogRecord('uvicorn.access', logging.INFO, '', 0,
                                 '%s - "%s %s HTTP/%s" %d',
                                 ('192.0.2.1', 'GET', '/api/health?summary=true', '1.1', code), None)

    policy = AccessLogFilter(app.routes)
    assert policy.filter(record(503))
    assert policy.filter(record(200)) == (logging.getLogger().getEffectiveLevel() <= logging.DEBUG)


def test_unexpected_server_error_keeps_private_response(auth_stack):
    api, *_ = auth_stack

    @api.app.get('/api/system/summary')
    def summary():
        raise RuntimeError('example-internal-detail')

    with TestClient(api.app, raise_server_exceptions=False) as client:
        response = client.get('/api/system/summary', headers={'Authorization': 'Bearer ' + TOKEN})
        assert response.status_code == 500
        assert response.headers['Cache-Control'] == 'private, no-store'
        assert response.headers['Referrer-Policy'] == 'no-referrer'
        assert response.json() == {'detail': 'Internal server error'}
