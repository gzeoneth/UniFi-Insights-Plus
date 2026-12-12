"""Serve immutable Vite bundles and their optional build-time gzip variants."""
import re

from starlette.datastructures import Headers
from starlette.exceptions import HTTPException
from starlette.staticfiles import StaticFiles


_HASHED = re.compile(r'.+-[\w-]{8,}\.(?:js|css|svg|png|woff2)$')


def _accepts_gzip(headers):
    for value in headers.getlist('accept-encoding'):
        for item in value.lower().split(','):
            coding, _, weight = item.partition(';')
            if coding.strip() == 'gzip':
                if not weight:
                    return True
                name, _, q = weight.partition('=')
                try:
                    return name.strip() == 'q' and 0 < float(q) <= 1
                except ValueError:
                    return False
    return False


class UIAssets(StaticFiles):
    async def get_response(self, path, scope):
        if not _HASHED.fullmatch(path):
            return await super().get_response(path, scope)

        headers = Headers(scope=scope)
        compressible = path.endswith(('.js', '.css'))
        response = None
        if compressible and 'range' not in headers and _accepts_gzip(headers):
            try:
                response = await super().get_response(path + '.gz', scope)
            except HTTPException as exc:
                if exc.status_code != 404:
                    raise
            else:
                if response.status_code == 200:
                    response.headers['Content-Encoding'] = 'gzip'
                    response.headers['Content-Type'] = 'text/css' if path.endswith('.css') else 'text/javascript'
        if response is None:
            response = await super().get_response(path, scope)
        if compressible:
            response.headers.add_vary_header('Accept-Encoding')
        response.headers['Cache-Control'] = 'public, max-age=31536000, immutable'
        return response
