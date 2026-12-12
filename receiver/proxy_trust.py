"""Proxy configuration shared with the local operator setup command."""

import hashlib
import hmac
import os
import sys


def derive_proxy_token():
    """Retain the deployed key order and domain separation on upgrades."""
    secret = (os.environ.get('SECRET_KEY') or os.environ.get('POSTGRES_PASSWORD')
              or os.environ.get('DB_PASSWORD'))
    if not secret:
        return None
    return hmac.new(secret.encode(), b'proxy-auth', hashlib.sha256).hexdigest()


def main():
    # Before an admin exists, the container terminal is the setup channel.
    # No startup logs, redirected output or database connection are needed.
    if not sys.stdout.isatty():
        raise SystemExit('Use an interactive container terminal to view proxy setup.')
    value = derive_proxy_token()
    if not value:
        raise SystemExit('Configure SECRET_KEY or the database password first.')
    print(f'X-ULI-Proxy-Auth: {value}')


if __name__ == '__main__':
    main()
