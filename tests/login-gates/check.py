"""Exercise real gate handlers against a recording Unix socket and a local OIDC issuer."""
import base64
import hashlib
import http.client
import http.cookies
import http.server
import json
from pathlib import Path
import secrets
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlencode, urlsplit

OIDC = sys.argv[1] == 'oidc'
HOST = 'example.com:8443'
ORIGIN = 'https://' + HOST
ISSUER = 'http://127.0.0.1:9481'
LOGIN = 'approver@example.com'
BACKUP = 'backup@example.com'
COOKIE = '__Host-approvals'
CSRF = COOKIE + '_csrf'
GATE = '/run/boopie-gate/gate.sock'
markers = [Path('/run/login', name).read_text().strip()
           for name in ('client_secret', 'cookie_secret', 'auth_key')]
basic = base64.b64encode(('approvals:' + markers[0]).encode()).decode()
markers.append(basic)
received = []
errors = []


def marker():
    markers.append(secrets.token_hex(24))
    return markers[-1]


def clean(data):
    assert not any(value.encode() in data for value in markers), 'credential escaped gate'


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


class Broker(QuietHandler):
    def do_GET(self):
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        clean(self.raw_requestline + bytes(self.headers) + body)
        received.append((self.command, self.path, self.headers, body))
        self.send_response(200)
        self.end_headers()

    do_POST = do_GET


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=')


def openssl(*args, data=None):
    return subprocess.check_output(['openssl', *args], input=data)


class Issuer(QuietHandler):
    failure = None
    rejected = 0

    def reply(self, status=200, **fields):
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        self.wfile.write(json.dumps(fields).encode())

    def do_GET(self):
        if self.failure == 'outage':
            self.send_error(503)
        elif self.path == '/.well-known/openid-configuration':
            self.reply(issuer=ISSUER, authorization_endpoint=ISSUER + '/authorize',
                       token_endpoint=ISSUER + '/token', jwks_uri=ISSUER + '/keys',
                       id_token_signing_alg_values_supported=['RS256'],
                       code_challenge_methods_supported=['S256'])
        elif self.path == '/keys':
            modulus = openssl('rsa', '-in', 'key', '-noout', '-modulus').split(b'=')[1]
            self.reply(keys=[dict(kty='RSA', alg='RS256', kid='test', e='AQAB',
                                  n=b64(bytes.fromhex(modulus.decode())).decode())])
        else:
            self.send_error(404)

    def do_POST(self):
        assert self.path == '/token'
        form = parse_qs(self.rfile.read(int(self.headers['Content-Length'])).decode())
        assert form['code'] == [code]
        # The OAuth client can retry with client_secret_post after a failed exchange.
        assert (self.headers.get('Authorization') == 'Basic ' + basic
                or form.get('client_secret') == [markers[0]])
        assert b64(hashlib.sha256(form['code_verifier'][0].encode()).digest()).decode() == challenge
        if self.failure:
            Issuer.rejected += 1
            if self.failure == 'outage':
                self.send_error(503, marker())
            else:
                self.reply(400, error='invalid_grant', error_description=marker())
            return
        claims = dict(iss=ISSUER, aud='approvals', sub='test', nonce=nonce,
                      exp=int(time.time()) + 3600, email=email, email_verified=verified)
        payload = b64(b'{"alg":"RS256","kid":"test"}') + b'.' + b64(json.dumps(claims).encode())
        signature = openssl('dgst', '-sha256', '-sign', 'key', data=payload)
        token = (payload + b'.' + b64(signature)).decode()
        markers.append(token)
        self.reply(token_type='Bearer', id_token=token, access_token=marker(),
                   refresh_token=marker(), expires_in=3600)


def start(server):
    # Never mistake a crashed fixture for a correctly denied login.
    server.handle_error = lambda *_: errors.append(sys.exc_info()[1])
    threading.Thread(target=server.serve_forever, daemon=True).start()


def inspect_headers(path, response, jar):
    # Register intentional cookie values before scanning the rest of the
    # response, so an echo in Location, another header or the body fails.
    expected = {'/oauth2/start': CSRF, '/oauth2/callback': COOKIE}.get(urlsplit(path).path)
    fields = []
    for name, value in response.getheaders():
        if name.lower() == 'set-cookie':
            if jar is not None:
                jar.load(value)
            pair, _, attributes = value.partition(';')
            key, _, secret = pair.partition('=')
            if secret:
                assert key == expected and response.status == 302, 'unexpected cookie issuance'
                clean(secret.encode())
                markers.append(secret)
                value = key + '=;' + attributes
        fields.append((name + ': ' + value).encode('latin-1'))
    clean(b'\n'.join(fields))


def request(path, headers=None, body=None, jar=None):
    headers = dict(headers or {})
    if jar:
        headers['Cookie'] = '; '.join(c.key + '=' + c.value for c in jar.values())
    conn = http.client.HTTPConnection(HOST, timeout=5)
    if OIDC:
        # Use the site's SNI on loopback inside the disposable test namespace.
        local = socket.create_connection(('127.0.0.1', 8443), timeout=5)
        conn.sock = ssl._create_unverified_context().wrap_socket(local, server_hostname='example.com')
    else:
        conn.sock = socket.socket(socket.AF_UNIX)
        conn.sock.settimeout(5)
        conn.sock.connect(GATE)
    conn.request('POST' if body else 'GET', path, body, {'Host': HOST, **headers})
    response = conn.getresponse()
    inspect_headers(path, response, jar)
    clean(response.read())
    conn.close()
    return response


def login(user, is_verified=True, rd='/', jar=None):
    global email, verified, code, nonce, challenge
    email, verified, code = user, is_verified, marker()
    start = request('/oauth2/start?' + urlencode({'rd': rd}))
    assert start.status == 302
    url = urlsplit(start.headers['Location'])
    assert url.scheme + '://' + url.netloc + url.path == ISSUER + '/authorize'
    query = parse_qs(url.query)
    assert query['redirect_uri'] == [ORIGIN + '/oauth2/callback']
    assert query['code_challenge_method'] == ['S256']
    nonce, challenge = query['nonce'][0], query['code_challenge'][0]
    csrf_cookie = start.headers['Set-Cookie'].split(';')[0]
    callback = '/oauth2/callback?' + urlencode({'code': code, 'state': query['state'][0]})
    return request(callback, {'Cookie': csrf_cookie}, jar=jar)


def session(user, rd='/'):
    cookies = http.cookies.SimpleCookie()
    result = login(user, rd=rd, jar=cookies)
    assert result.status == 302 and result.headers['Location'] == '/'
    cookie = cookies[COOKIE]
    assert cookie['secure'] and cookie['httponly'] and cookie['samesite'].lower() == 'lax'
    assert cookie['path'] == '/' and not cookie['domain']
    del cookies[CSRF]  # Cleared by the callback.
    return cookies


def authorized(jar, user):
    assert request('/', jar=jar).status == 200
    assert len(received) == 1
    assert received.pop()[2].get_all('X-Approver-Email') == [user]


def refused(**kwargs):
    result = request('/', **kwargs)
    assert result.status == 303 and result.headers['Location'].startswith('/oauth2/start?')
    assert not received, 'denied request reached broker'


def check_expiry(failure):
    jar = session(LOGIN)
    original = COOKIE + '=' + jar[COOKIE].value
    lifetime = int(jar[COOKIE]['max-age'])
    assert 5 <= lifetime <= 15, 'expected shortened test lifetime'
    deadline = time.monotonic() + lifetime
    Issuer.failure = failure
    # Tokens last an hour. Exercise the same session repeatedly, accepting
    # Set-Cookie but ignoring client-side expiry. Allow for whole-second signing.
    while time.monotonic() < deadline - 2:
        authorized(jar, LOGIN)
        time.sleep(.5)
    time.sleep(max(0, deadline + 1 - time.monotonic()))
    refused(jar=jar)
    refused(headers={'Cookie': original})
    if failure:
        before = Issuer.rejected
        assert login(LOGIN).status == 403
        assert Issuer.rejected > before and not received
        Issuer.failure = None


def check_removal():
    # The still-allowed session is older: expiry or a key change would
    # invalidate it too, not just the removed address.
    backup = session(BACKUP)
    removed = session(LOGIN)
    authorized(removed, LOGIN)
    Path('/results/revoke').touch()
    deadline = time.monotonic() + 20
    while not Path('/results/recreated').exists() or request('/').status != 303:
        assert time.monotonic() < deadline, 'login not recreated'
        time.sleep(.1)
    refused(jar=removed)
    authorized(backup, BACKUP)


def check():
    start(socketserver.UnixStreamServer('/run/aac-broker/web.sock', Broker))
    if OIDC:
        openssl('genrsa', '-out', 'key', '2048')
        start(http.server.HTTPServer(('127.0.0.1', 9481), Issuer))
        Path('/results/ready').touch()
    for _ in range(300):
        try:
            if OIDC:
                if request('/').status == 303:
                    break
            elif Path(GATE).is_socket():
                assert Path(GATE).stat().st_mode & 0o777 == 0o600
                break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(.1)
    else:
        raise RuntimeError('gate not ready')

    forged = {h: 'forged@example.com' for h in ('X-Approver-Email', 'Remote-Email',
              'X-Auth-Request-Email', 'X-Forwarded-Email', 'Tailscale-User-Name')}
    forged.update({'Cookie': 'other=' + marker(), 'Authorization': 'Bearer ' + marker(),
                   'X-Auth-Request-Access-Token': marker(), 'X-Forwarded-Access-Token': marker()})
    if OIDC:
        forged['Tailscale-User-Login'] = LOGIN
    assert request('/healthz', forged).status == 200
    assert len(received) == 1 and received[0][1] == '/healthz'
    health = received.pop()[2]
    assert not set(map(str.lower, forged)).intersection(map(str.lower, health))
    clean(bytes(health))
    for path in ('/', '/r/test', '/healthz/other'):
        for headers in ({}, forged):
            result = request(path, headers)
            assert result.status == (303 if OIDC else 403)
            if OIDC:
                target = urlsplit(result.headers['Location'])
                assert target.path == '/oauth2/start' and parse_qs(target.query)['rd'] == [path]
    assert request('/r/test', forged, 'mode=once').status == (303 if OIDC else 403)
    if OIDC:
        assert login('outside@example.com').status == 403
        assert login(LOGIN, False).status == 403
        cookies = session(LOGIN, 'https://other.example.com/')
        allowed = {'Cookie': COOKIE + '=' + cookies[COOKIE].value}
        assert request('/', {'Cookie': allowed['Cookie'] + 'broken'}).status == 303
    else:
        for user in ('outside@example.com', '', LOGIN + ',other@example.com', '=?utf-8?q?test?='):
            assert request('/', {**forged, 'Tailscale-User-Login': user}).status == 403
        allowed = {'Tailscale-User-Login': LOGIN}
        assert request('/', {**allowed, 'Tailscale-Funnel-Request': '?1'}).status == 403
    assert not received, 'unauthorized request reached broker'

    assert request('/', allowed).status == 200
    assert len(received) == 1
    page = received.pop()[2]
    assert page.get_all('X-Approver-Email') == [LOGIN]
    clean(bytes(page))
    csrf = {'Origin': ORIGIN, 'Sec-Fetch-Site': 'same-origin',
            'Content-Type': 'application/x-www-form-urlencoded'}
    assert request('/r/test', {**forged, **allowed, **csrf}, 'mode=once').status == 200
    assert len(received) == 1
    method, path, headers, body = received.pop()
    assert (method, path, body) == ('POST', '/r/test', b'mode=once')
    assert headers.get_all('X-Approver-Email') == [LOGIN]
    for key, value in csrf.items():
        assert headers.get_all(key) == [value]
    for key in (forged | allowed).keys() - {'X-Approver-Email'}:
        assert key not in headers
    clean(bytes(headers) + body)
    if OIDC:
        assert request('/oauth2/sign_out', allowed).status == 302
        assert not received
        check_expiry(None)  # Even an available issuer cannot extend the cookie.
        check_expiry('outage')
        check_expiry('disabled')
        check_removal()


try:
    check()
    if errors:
        raise errors[0]
    print(sys.argv[1], 'login gate passed')
finally:
    Path('/results/markers').write_text('\n'.join(markers) + '\n')
