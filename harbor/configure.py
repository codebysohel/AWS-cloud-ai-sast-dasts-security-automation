#!/usr/bin/env python3
"""Run as root on the Harbor VM after installation. Fail on any API error."""
import base64
import json
import ssl
import urllib.error
import urllib.request
from pathlib import Path

BASE = Path('/opt/harbor-local')
URL = 'https://192.168.81.132/api/v2.0'
context = ssl.create_default_context(cafile=str(BASE / 'cert/ca.crt'))
password = (BASE / 'secrets/admin-password').read_text().strip()
auth = base64.b64encode(('admin:' + password).encode()).decode()


def request(method, path, body=None, missing=False):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(URL + path, data=data, method=method,
                                 headers={'Authorization': 'Basic ' + auth,
                                          'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, context=context, timeout=60) as response:
            raw = response.read()
            return json.loads(raw) if raw else None
    except urllib.error.HTTPError as error:
        if missing and error.code == 404:
            return None
        raise RuntimeError(f'{method} {path} failed: HTTP {error.code}') from None


request('PUT', '/configurations', {'self_registration': False,
                                 'project_creation_restriction': 'adminonly'})
for name in ('library', 'staging', 'release'):
    metadata = {'public': 'false', 'auto_scan': 'true',
                'prevent_vul': 'true', 'severity': 'high'}
    project = request('GET', '/projects/' + name, missing=True)
    if project is None:
        request('POST', '/projects', {'project_name': name, 'metadata': metadata})
    else:
        request('PUT', '/projects/' + name, {'metadata': metadata})
    actual = request('GET', '/projects/' + name)['metadata']
    for key, value in metadata.items():
        if actual.get(key) != value:
            raise RuntimeError(f'{name}: setting {key} was not applied')
    print(f'{name}: private, automatic scanning, High/Critical pull block verified')

def save_robot(name, filename, permissions):
    secret_file = BASE / 'secrets' / filename
    if secret_file.exists():
        return
    robots = request('GET', '/robots?page_size=100')
    if any(r.get('name', '') == 'robot$' + name for r in robots):
        raise SystemExit(f'Existing {name} robot found without a saved secret. Rotate it explicitly.')
    robot = request('POST', '/robots', {
        'name': name, 'description': 'Local Harbor deployment automation',
        'duration': 30, 'level': 'system', 'disable': False,
        'permissions': permissions})
    secret_file.write_text(json.dumps(robot, indent=2) + '\n')
    secret_file.chmod(0o600)


ci_access = [{'resource': 'repository', 'action': action} for action in ('pull', 'push')]
ci_access += [{'resource': 'artifact', 'action': 'read'},
              {'resource': 'scan', 'action': 'create'},
              {'resource': 'scan', 'action': 'read'}]
save_robot('local-ci', 'ci-robot.json', [
    {'kind': 'project', 'namespace': name, 'access': ci_access}
    for name in ('staging', 'release')])
save_robot('local-deploy', 'deploy-robot.json', [
    {'kind': 'project', 'namespace': 'release',
     'access': [{'resource': 'repository', 'action': 'pull'}]}])

rules = request('GET', '/projects/release/immutabletagrules')
def covers_everything(rule):
    tags = rule.get('tag_selectors', [])
    repositories = rule.get('scope_selectors', {}).get('repository', [])
    return (not rule.get('disabled') and rule.get('action') == 'immutable'
            and any(s.get('kind') == 'doublestar' and s.get('decoration') == 'matches'
                    and s.get('pattern') == '**' for s in tags)
            and any(s.get('kind') == 'doublestar' and s.get('decoration') == 'repoMatches'
                    and s.get('pattern') == '**' for s in repositories))


if not any(covers_everything(rule) for rule in rules):
    request('POST', '/projects/release/immutabletagrules', {
        'priority': 1, 'disabled': False, 'action': 'immutable',
        'template': 'immutable_template',
        'tag_selectors': [{'kind': 'doublestar', 'decoration': 'matches', 'pattern': '**'}],
        'scope_selectors': {'repository': [
            {'kind': 'doublestar', 'decoration': 'repoMatches', 'pattern': '**'}]}})
print('Release tags: immutable. CI and pull-only deployment robot credentials saved under secrets/.')
health = request('GET', '/health')
print('Harbor health:', health.get('status', 'unknown'))
if health.get('status') != 'healthy':
    raise SystemExit('Harbor is not healthy; inspect docker compose ps and logs.')
