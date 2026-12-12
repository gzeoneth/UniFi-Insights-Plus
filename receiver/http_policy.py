"""Bound the information retained by browser caches and HTTP access logs."""

import logging

from starlette.datastructures import MutableHeaders


PRIVATE_HEADERS = {
    'Cache-Control': 'private, no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
}


class ResponsePolicy:
    """Apply policy at the response start, without buffering streams or files."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http':
            return await self.app(scope, receive, send)
        is_api = scope['path'].startswith('/api/')

        async def send_headers(message):
            if message['type'] == 'http.response.start':
                headers = MutableHeaders(scope=message)
                if is_api:
                    # Also covers downloads, redirects and auth middleware errors.
                    headers.update(PRIVATE_HEADERS)
                else:
                    headers.setdefault('X-Content-Type-Options', 'nosniff')
                    headers.setdefault('Referrer-Policy', 'no-referrer')
                if headers.get('content-type', '').startswith('text/html'):
                    # Keep dashboard embedding, map workers and copy controls available.
                    headers.setdefault('Content-Security-Policy',
                                       "base-uri 'none'; object-src 'none'; form-action 'self'")
                    headers.setdefault('Permissions-Policy',
                                       'camera=(), microphone=(), geolocation=(), payment=(), usb=()')
                if 'access-control-allow-origin' in headers:
                    headers.add_vary_header('Origin')
            await send(message)

        await self.app(scope, receive, send_headers)


class AccessLogFilter(logging.Filter):
    """Keep method, route template and status, excluding addresses and inputs."""

    def __init__(self, routes):
        super().__init__()
        self.static = set()
        self.dynamic = []
        for route in routes:
            path = getattr(route, 'path', '')
            if not path.startswith('/api/'):
                continue
            if '{' in path:
                self.dynamic.append((route.path_regex, path))
            else:
                self.static.add(path)

    def route_label(self, path):
        if path in self.static:
            return path
        if path.startswith('/api/'):
            for pattern, label in self.dynamic:
                if pattern.fullmatch(path):
                    return label
            return '/api/*'
        return '/assets/*' if path.startswith('/assets/') else '/'

    def filter(self, record):
        # Uvicorn's AccessFormatter also consumes these five arguments directly.
        # Don't render an unknown format or keep a raw request target in args.
        if not isinstance(record.args, tuple) or len(record.args) != 5:
            return False
        _, method, target, version, status = record.args
        label = self.route_label(target.partition('?')[0])
        record.args = ('-', method, label, version, status)
        if (method == 'GET' and status < 400
                and label in ('/api/health', '/api/health/ingest', '/api/logs')):
            return logging.getLogger().getEffectiveLevel() <= logging.DEBUG
        return True
