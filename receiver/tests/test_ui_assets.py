"""Build-time gzip, asset caching and conditional requests."""
import gzip

import pytest
from starlette.applications import Starlette
from starlette.testclient import TestClient

from ui_assets import UIAssets


@pytest.fixture
def assets(tmp_path):
    for suffix in ('js', 'css'):
        bundle = tmp_path / f'index-a1_B0-cd.{suffix}'
        bundle.write_bytes(b'/* example */' * 200)
        (tmp_path / (bundle.name + '.gz')).write_bytes(gzip.compress(bundle.read_bytes()))
    (tmp_path / 'tiny-01234567.js').write_bytes(b'/* small */')
    (tmp_path / 'plain.js').write_bytes(b'/* plain */')
    app = Starlette()
    app.mount('/', UIAssets(directory=tmp_path))
    with TestClient(app) as client:
        yield client


@pytest.mark.parametrize('suffix,mime', [('js', 'text/javascript'), ('css', 'text/css')])
def test_bundle(assets, suffix, mime):
    url = f'/index-a1_B0-cd.{suffix}'
    compressed = assets.get(url, headers={'Accept-Encoding': 'br, gzip;q=0.5'})
    assert compressed.headers['content-type'] == mime
    assert compressed.headers['content-encoding'] == 'gzip'
    assert compressed.headers['vary'] == 'Accept-Encoding'
    assert 'immutable' in compressed.headers['cache-control']
    assert compressed.content == b'/* example */' * 200
    for coding in ('identity', 'gzip;q=0', 'br', 'xgzip', 'gzip;q=invalid'):
        raw = assets.get(url, headers={'Accept-Encoding': coding})
        assert 'content-encoding' not in raw.headers
        assert raw.content == compressed.content
        assert raw.headers['etag'] != compressed.headers['etag']
        assert 'Accept-Encoding' in raw.headers['vary']
    assert assets.head(url).headers['content-length'] == compressed.headers['content-length']
    cached = assets.get(url, headers={'If-None-Match': compressed.headers['etag']})
    assert cached.status_code == 304
    assert 'Accept-Encoding' in cached.headers['vary']
    assert assets.get(url, headers={'Range': 'bytes=0-3'}).content == b'/* e'


def test_uncompressed_files_still_work(assets):
    assert assets.get('/tiny-01234567.js').content == b'/* small */'
    assert 'cache-control' not in assets.get('/plain.js').headers
    assert assets.get('/missing-abc12345.css').status_code == 404
