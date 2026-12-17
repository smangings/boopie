"""Check the shipped Compose model before emitting a disposable test override."""
import json
from pathlib import Path
import sys

recipe = sys.argv[1]
services = json.load(sys.stdin)['services']
login = services['login']
assert not login.get('ports')
assert not services['caddy'].get('env_file')
gate = Path('deploy/login-gates', recipe)
assert 'output discard' in {line.strip() for line in (gate / 'Caddyfile').read_text().splitlines()}

if recipe == 'oidc':
    command = login['command']
    for flag, value in {
        'cookie-expire': '1h', 'cookie-refresh': '0', 'skip-jwt-bearer-tokens': 'false',
        'request-logging': 'false', 'auth-logging': 'false', 'standard-logging': 'false',
        'errors-to-info-log': 'true',
    }.items():
        matches = [arg for arg in command if arg.partition('=')[0] == '--' + flag]
        assert matches == [f'--{flag}={value}'], flag
    forbidden = {'--email-domain', '--trusted-ip', '--skip-auth-route', '--skip-auth-regex',
                 '--skip-auth-preflight', '--api-route', '--whitelist-domain'}
    assert not forbidden.intersection(arg.partition('=')[0] for arg in command)
    # Keep the exact command under test, except for the clock scale.
    command[command.index('--cookie-expire=1h')] = '--cookie-expire=12s'
    override = {'command': command}
else:
    assert not services['caddy'].get('ports')
    assert login['environment']['TS_AUTHKEY'] == 'file:/run/secrets/auth_key'
    assert login['logging']['driver'] == 'none'
    serve = json.loads((gate / 'serve/serve.json').read_text())
    assert serve['TCP'] == {'443': {'HTTPS': True}} and not serve.get('AllowFunnel')
    assert serve['Web']['${TS_CERT_DOMAIN}:443']['Handlers']['/']['Proxy'] == 'unix:/run/boopie-gate/gate.sock'
    # Observe a failed enrollment without contacting any control plane.
    override = {'network_mode': 'none', 'restart': 'no', 'logging': {'driver': 'json-file'},
                'environment': {'TS_EXTRA_ARGS': '--timeout=3s'}}

json.dump({'services': {'login': override}}, sys.stdout)
