"""HTTP contracts for the synthetic CI container. Never follow redirects."""
import gzip
import hashlib
import json
import os
import re
import sys
from http.client import HTTPConnection
from pathlib import Path

CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
IMMUTABLE = 'public, max-age=31536000, immutable'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def check_ui(get, enabled, manifest):
    if not enabled:
        for path in ('/ui', '/ui/'):
            get(path, 404)
        return
    headers, _ = get('/ui', 308)
    require(headers.get('location') == '/ui/' and headers.get('cache-control') == 'no-store', 'UI redirect')
    headers, index = get('/ui/', 200)
    for name, value in {'content-security-policy': CSP, 'referrer-policy': 'no-referrer',
                        'x-content-type-options': 'nosniff', 'cache-control': 'no-store',
                        'permissions-policy': 'camera=(), microphone=(), geolocation=()'}.items():
        require(headers.get(name) == value, name)
    seen = set()
    hashed = 0
    for line in manifest.splitlines():
        if line.startswith('#'):
            continue
        digest, name = line.split('  ')
        require(name not in seen, 'duplicate asset')
        seen.add(name)
        if name == 'index.html':
            data = index
        else:
            require(re.fullmatch(r'assets/[a-zA-Z0-9_.-]+', name), 'asset path')
            hashed_name = re.search(r'-[0-9a-f]{8,64}[.](js|css|svg)$', name)
            hashed += int(bool(hashed_name))
            cache = IMMUTABLE if hashed_name else 'no-store'
            path = '/web/' + name
            headers, data = get(path, 200, 'gzip;q=0, identity')
            require('content-encoding' not in headers and headers.get('cache-control') == cache, path)
            headers, encoded = get(path, 200, 'gzip, identity;q=0')
            require(headers.get('content-encoding') == 'gzip' and headers.get('cache-control') == cache
                    and headers.get('vary', '').lower() == 'accept-encoding', path)
            require(gzip.decompress(encoded) == data, 'gzip mismatch')
        require(hashlib.sha256(data).hexdigest() == digest, 'manifest digest mismatch')
    require('index.html' in seen and hashed > 0, 'incomplete manifest')
    refs = re.findall(r'/web/(assets/[^" ]+)', index.decode('utf-8'))
    require(refs and set(refs) <= seen, 'missing entry asset')


def check_reminders(get, enabled):
    _, body = get('/api/v1/reminders?conversation_key=group%3A10001', 200 if enabled else 501)
    data = json.loads(body)
    if enabled:
        # A fresh instance must have no records and must never echo the synthetic key.
        require(set(data) == {'conversation_key_masked', 'items'} and data['items'] == []
                and data['conversation_key_masked'] == '<redacted chars=11 bytes=11>', 'reminder metadata')
    else:
        require(data['error']['code'] == 'feature_disabled', 'reminders disabled')


def fetch(path, expected, encoding='identity'):
    headers = {'Accept-Encoding': encoding}
    if path.startswith('/api/'):
        headers['Authorization'] = 'Bearer ' + os.environ['SOLEN_CONTROL_TOKEN']
    conn = HTTPConnection('127.0.0.1', int(sys.argv[1]), timeout=10)
    try:
        conn.request('GET', path, headers=headers)
        response = conn.getresponse()
        require(response.status == expected, f'{path} expected {expected}, got {response.status}')
        return {k.lower(): v for k, v in response.getheaders()}, response.read()
    finally:
        conn.close()


if __name__ == '__main__':
    web = sys.argv[3] == 'true'
    check_reminders(fetch, sys.argv[2] == 'true')
    check_ui(fetch, web, Path(sys.argv[4]).read_text(encoding='utf-8') if web else '')
