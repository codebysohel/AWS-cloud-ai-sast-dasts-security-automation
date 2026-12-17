#!/usr/bin/env python3
"""Local source-to-Harbor pipeline. Run on Ubuntu with sudo python3 pipeline.py."""
import base64
import contextlib
import datetime
import fcntl
import hashlib
import json
import os
import re
import runpy
import shutil
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / 'app'
HARBOR = Path('/opt/harbor-local')
DEPLOY = Path('/opt/secure-encryption')
HOST = '192.168.81.132'
REPOSITORY = 'secure-encryption'
STARTED = datetime.datetime.now(datetime.timezone.utc)
BUILD = STARTED.strftime('%Y%m%dT%H%M%SZ')
RUN = ROOT / 'runs' / BUILD
CURRENT = None
STATE = {'build': BUILD, 'started': STARTED.isoformat(), 'status': 'running', 'stages': [],
         'harbor': 'https://' + HOST, 'application': 'http://localhost:8080',
         'aws_operations_tested': False}


def persist():
    temp = RUN / 'run.json.tmp'
    temp.write_text(json.dumps(STATE, indent=2) + '\n')
    temp.replace(RUN / 'run.json')


@contextlib.contextmanager
def stage(name, title):
    global CURRENT
    CURRENT = {'id': name, 'title': title, 'status': 'running',
               'started': datetime.datetime.now(datetime.timezone.utc).isoformat(),
               'log': name + '.log'}
    STATE['stages'].append(CURRENT)
    persist()
    print('\n=== ' + title + ' ===', flush=True)
    try:
        yield
        CURRENT['status'] = 'passed'
    except Exception:
        CURRENT['status'] = 'failed'
        raise
    finally:
        CURRENT['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        persist()


def log(message):
    print(message, flush=True)
    with (RUN / CURRENT['log']).open('a') as stream:
        stream.write(message + '\n')


def command(args, env=None, input_text=None, quiet_command=False):
    if not quiet_command:
        log('$ ' + ' '.join(str(arg) for arg in args))
    result = subprocess.run([str(arg) for arg in args], env=env, input=input_text,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if result.stdout:
        log(result.stdout.rstrip())
    if result.returncode:
        raise RuntimeError('Command failed with exit code ' + str(result.returncode))
    return result.stdout


def main():
    if os.geteuid() != 0:
        raise SystemExit('Run with sudo python3 pipeline.py')
    lock = open('/run/secure-encryption-pipeline.lock', 'w')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise SystemExit('Another pipeline run is already active')
    RUN.mkdir(parents=True, mode=0o755)
    persist()
    context = ssl.create_default_context(cafile=str(HARBOR / 'cert/ca.crt'))
    ci = json.loads((HARBOR / 'secrets/ci-robot.json').read_text())
    deploy = json.loads((HARBOR / 'secrets/deploy-robot.json').read_text())
    auth = 'Basic ' + base64.b64encode((ci['name'] + ':' + ci['secret']).encode()).decode()

    def api(path):
        req = urllib.request.Request('https://' + HOST + '/api/v2.0' + path,
                                     headers={'Authorization': auth})
        with urllib.request.urlopen(req, context=context, timeout=60) as response:
            return json.load(response)

    def artifact(project, reference):
        return api('/projects/' + project + '/repositories/' + REPOSITORY + '/artifacts/'
                   + urllib.parse.quote(reference, safe=':') + '?with_scan_overview=true')

    check_report = runpy.run_path(str(HARBOR / 'tools/gate.py'))['check_report']

    def wait_for_scan(project, digest):
        deadline = time.monotonic() + 1800
        last = None
        while time.monotonic() < deadline:
            data = artifact(project, digest)
            reports = [value for mime, value in (data.get('scan_overview') or {}).items()
                       if mime.startswith('application/vnd.security.vulnerability.report')]
            if len(reports) > 1:
                raise RuntimeError('Multiple vulnerability reports; gate fails closed')
            report = reports[0] if reports else {}
            status = report.get('scan_status', 'Pending')
            if status != last:
                log(project + ' scan: ' + status)
                last = status
            if status == 'Success':
                (RUN / (project + '-scan.json')).write_text(json.dumps(report, indent=2) + '\n')
                counts = check_report(report)
                log('PASS at High threshold: ' + json.dumps(counts, sort_keys=True))
                return data
            if status.lower() in ('error', 'failed', 'stopped'):
                raise RuntimeError('Scanner failed: ' + status)
            time.sleep(5)
        raise RuntimeError('Scan timed out; promotion and deployment are blocked')

    with tempfile.TemporaryDirectory(prefix='secure-encryption-auth-') as authdir:
        ci_env = dict(os.environ, DOCKER_CONFIG=str(Path(authdir) / 'ci'))
        deploy_env = dict(os.environ, DOCKER_CONFIG=str(Path(authdir) / 'deploy'))
        with stage('01-source', 'Source snapshot and dependency lock'):
            log('Application source: ' + str(SOURCE))
            log('Build: ' + BUILD)
            command(['hostname'])
            command(['docker', 'version', '--format', '{{.Server.Version}}'])
            command(['docker', 'pull', 'python:3.13-alpine'])
            base = json.loads(command(['docker', 'image', 'inspect', 'python:3.13-alpine']))[0]['RepoDigests'][0]
            STATE['base_image'] = base
            command(['docker', 'build', '--build-arg', 'BASE_IMAGE=' + base,
                     '-f', str(ROOT / 'tools.Dockerfile'), '-t', 'secure-encryption-tools:local', str(ROOT)])
            command(['docker', 'run', '--rm', '-v', str(SOURCE) + ':/workspace',
                     'secure-encryption-tools:local', 'sh', '-ec',
                     'python -m venv /tmp/runtime && /tmp/runtime/bin/pip install -r /workspace/requirements.in'
                     ' && /tmp/runtime/bin/pip freeze > /workspace/requirements.lock'])
            snapshot = RUN / 'source'
            shutil.copytree(SOURCE, snapshot, ignore=shutil.ignore_patterns('__pycache__', '.venv', '.git'))
            source_files = sorted(p for p in snapshot.iterdir() if p.is_file())
            hashes = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in source_files}
            STATE['source_sha256'] = hashlib.sha256(json.dumps(hashes, sort_keys=True).encode()).hexdigest()
            STATE['tag'] = BUILD.lower() + '-' + STATE['source_sha256'][:10]
            (RUN / 'source-manifest.json').write_text(json.dumps(hashes, indent=2) + '\n')
            log('Source SHA256: ' + STATE['source_sha256'])
            log('Runtime dependencies:\n' + (snapshot / 'requirements.lock').read_text())
        with stage('02-secrets', 'Secrets scan with Gitleaks'):
            command(['docker', 'run', '--rm', '-v', str(snapshot) + ':/repo:ro',
                     'ghcr.io/gitleaks/gitleaks:v8.30.1', 'dir', '/repo', '--no-banner', '--redact'])
        with stage('03-sast', 'Python static analysis with Bandit'):
            command(['docker', 'run', '--rm', '-v', str(snapshot) + ':/workspace:ro',
                     'secure-encryption-tools:local', 'bandit', '-ll',
                     'app.py', 'aws_ops.py', 'wsgi.py'])
        with stage('04-dependencies', 'Dependency vulnerability audit'):
            command(['docker', 'run', '--rm', '-v', str(snapshot) + ':/workspace:ro',
                     'secure-encryption-tools:local', 'pip-audit', '-r', 'requirements.lock', '--strict'])
        with stage('05-tests', 'Application integration tests'):
            command(['docker', 'run', '--rm', '-v', str(snapshot) + ':/workspace:ro',
                     'secure-encryption-tools:local', 'sh', '-ec',
                     'python -m venv /tmp/runtime && /tmp/runtime/bin/pip -q install -r requirements.lock'
                     ' && /tmp/runtime/bin/python tests.py'])
        local_image = 'secure-encryption:' + STATE['tag']
        with stage('06-build', 'Build the nonroot Docker image'):
            command(['docker', 'build', '--build-arg', 'BASE_IMAGE=' + base,
                     '--label', 'org.opencontainers.image.title=Secure S3 Encryptor',
                     '--label', 'org.opencontainers.image.revision=' + STATE['source_sha256'],
                     '--label', 'org.opencontainers.image.created=' + STARTED.isoformat(),
                     '-t', local_image, str(snapshot)])
            info = json.loads(command(['docker', 'image', 'inspect', local_image]))[0]
            STATE['local_image'] = local_image
            STATE['image_id'] = info['Id']
            STATE['image_size_bytes'] = info['Size']
            if info['Config']['User'] != '10001:10001':
                raise RuntimeError('Image is not configured to run as nonroot')
        staging = HOST + '/staging/' + REPOSITORY
        release = HOST + '/release/' + REPOSITORY
        with stage('07-push', 'Immediately push the built image to Harbor staging'):
            command(['docker', 'login', HOST, '-u', ci['name'], '--password-stdin'], env=ci_env,
                    input_text=ci['secret'] + '\n')
            command(['docker', 'tag', local_image, staging + ':' + STATE['tag']])
            command(['docker', 'push', staging + ':' + STATE['tag']], env=ci_env)
            info = json.loads(command(['docker', 'image', 'inspect', local_image]))[0]
            digests = {item.split('@', 1)[1] for item in info.get('RepoDigests', [])
                       if item.startswith(staging + '@')}
            if len(digests) != 1:
                raise RuntimeError('Cannot identify exact pushed digest')
            digest = digests.pop()
            STATE['digest'] = digest
            STATE['staging_image'] = staging + '@' + digest
        with stage('08-scan', 'Harbor Trivy scan and fail closed severity gate'):
            wait_for_scan('staging', digest)
        with stage('09-promote', 'Promote the approved digest to immutable release'):
            command(['docker', 'pull', staging + '@' + digest], env=ci_env)
            command(['docker', 'tag', staging + '@' + digest, release + ':' + STATE['tag']])
            command(['docker', 'push', release + ':' + STATE['tag']], env=ci_env)
            if artifact('release', STATE['tag']).get('digest') != digest:
                raise RuntimeError('Release manifest differs from scanned image')
            wait_for_scan('release', digest)
            STATE['approved_image'] = release + '@' + digest
        with stage('10-deploy', 'Deploy from release and verify local application'):
            DEPLOY.mkdir(mode=0o755, exist_ok=True)
            (DEPLOY / 'deployment.env').write_text('APPROVED_IMAGE=' + STATE['approved_image'] + '\n')
            shutil.copyfile(ROOT / 'compose.yaml', DEPLOY / 'compose.yaml')
            command(['docker', 'login', HOST, '-u', deploy['name'], '--password-stdin'], env=deploy_env,
                    input_text=deploy['secret'] + '\n')
            command(['docker', 'compose', '--env-file', str(DEPLOY / 'deployment.env'),
                     '-f', str(DEPLOY / 'compose.yaml'), 'up', '-d', '--pull', 'always'], env=deploy_env)
            deadline = time.monotonic() + 120
            while time.monotonic() < deadline:
                data = json.loads(subprocess.check_output(['docker', 'inspect', 'secure-encryption-app']))[0]
                if data['State'].get('Health', {}).get('Status') == 'healthy':
                    break
                time.sleep(3)
            else:
                raise RuntimeError('Deployed container did not become healthy')
            if data['Config']['Image'] != STATE['approved_image']:
                raise RuntimeError('Deployment is not using the approved manifest digest')
            bindings = data['HostConfig']['PortBindings']['8000/tcp']
            if any(binding['HostIp'] != '127.0.0.1' for binding in bindings):
                raise RuntimeError('Application must be bound to VM localhost')
            with urllib.request.urlopen('http://127.0.0.1:8080/api/health', timeout=10) as response:
                health = json.load(response)
            if health != {'status': 'ok'}:
                raise RuntimeError('Invalid application health response')
            with urllib.request.urlopen('http://127.0.0.1:8080/', timeout=10) as response:
                if b'Secure S3 Encryptor' not in response.read():
                    raise RuntimeError('Application frontend is not available')
            log('Health: ' + json.dumps(health))
            log('Deployed digest: ' + STATE['approved_image'])
            log('Container user: ' + data['Config']['User'])
            log('Read-only filesystem: ' + str(data['HostConfig']['ReadonlyRootfs']))
            log('Listen address: 127.0.0.1:8080')
            log('AWS operations were not invoked. Live AWS testing requires user-supplied credentials.')
            STATE['application_health'] = health
            command(['docker', 'ps', '--filter', 'name=secure-encryption-app', '--format', '{{.Names}} {{.Status}} {{.Ports}}'])
    STATE['status'] = 'passed'
    STATE['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    persist()
    latest = ROOT / 'runs/latest'
    latest_tmp = ROOT / 'runs/latest.tmp'
    if latest_tmp.is_symlink():
        latest_tmp.unlink()
    latest_tmp.symlink_to(BUILD, target_is_directory=True)
    latest_tmp.replace(latest)
    print('\nPIPELINE PASSED\n' + STATE['approved_image'], flush=True)


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        STATE['status'] = 'failed'
        STATE['error'] = str(error)
        STATE['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if RUN.exists():
            persist()
        raise
