#!/usr/bin/env python3
"""Push, scan, and promote an exact digest in the local Harbor registry."""
import argparse
import base64
import json
import os
import re
import ssl
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HOST = '192.168.81.132'
BASE = Path('/opt/harbor-local')


def check_report(report):
    if report.get('scan_status') != 'Success':
        raise RuntimeError('Scan did not succeed')
    summary = report.get('summary', {})
    total = summary.get('total')
    counts = summary.get('summary')
    if not isinstance(total, int) or total < 0 or not isinstance(counts, dict):
        raise RuntimeError('Missing or invalid vulnerability summary')
    if any(not isinstance(v, int) or v < 0 for v in counts.values()):
        raise RuntimeError('Invalid vulnerability counts')
    if sum(counts.values()) != total:
        raise RuntimeError('Vulnerability counts do not match report total')
    for severity, count in counts.items():
        if count and severity.lower() not in ('none', 'negligible', 'low', 'medium'):
            raise RuntimeError(f'Blocked: {count} {severity} vulnerabilities')
    if report.get('severity', '').lower() not in ('none', 'negligible', 'low', 'medium'):
        raise RuntimeError('Blocked: report severity is not acceptable')
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('image', help='Local Docker image already built and source-scanned')
    parser.add_argument('repository', help='Repository name without slashes')
    parser.add_argument('tag', help='Unique immutable release tag')
    parser.add_argument('--timeout', type=int, default=1800)
    args = parser.parse_args()
    if not re.fullmatch(r'[a-z0-9]+(?:[._-][a-z0-9]+)*', args.repository):
        parser.error('Invalid repository name')
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', args.tag):
        parser.error('Invalid tag')
    credentials = json.loads((BASE / 'secrets/ci-robot.json').read_text())
    authorization = base64.b64encode((credentials['name'] + ':' + credentials['secret']).encode()).decode()
    context = ssl.create_default_context(cafile=str(BASE / 'cert/ca.crt'))

    def api(method, path):
        req = urllib.request.Request('https://' + HOST + '/api/v2.0' + path,
                                     method=method, headers={'Authorization': 'Basic ' + authorization})
        try:
            with urllib.request.urlopen(req, context=context, timeout=60) as response:
                data = response.read()
                return json.loads(data) if data else None
        except urllib.error.HTTPError as error:
            raise RuntimeError(f'Harbor {method} {path}: HTTP {error.code}') from None

    def artifact(project, reference):
        path = '/projects/{}/repositories/{}/artifacts/{}?with_scan_overview=true'
        return api('GET', path.format(project, args.repository, urllib.parse.quote(reference, safe=':')))

    def wait_scan(project, digest):
        deadline = time.monotonic() + args.timeout
        last_status = None
        while time.monotonic() < deadline:
            data = artifact(project, digest)
            reports = data.get('scan_overview', {})
            reports = [r for mime, r in reports.items()
                       if mime.startswith('application/vnd.security.vulnerability.report')]
            if len(reports) > 1:
                raise RuntimeError('Ambiguous vulnerability reports')
            report = reports[0] if reports else {}
            status = report.get('scan_status', 'Waiting for scan')
            if status != last_status:
                print(f'{project}: {status}', flush=True)
                last_status = status
            if status == 'Success':
                counts = check_report(report)
                print(f'{project}: scan passed: {json.dumps(counts, sort_keys=True)}', flush=True)
                return data
            if status.lower() in ('error', 'failed', 'stopped'):
                raise RuntimeError(f'{project}: scan {status}; refusing promotion')
            time.sleep(5)
        raise RuntimeError(f'{project}: scan timed out; refusing deployment')

    staging = f'{HOST}/staging/{args.repository}'
    release = f'{HOST}/release/{args.repository}'
    with tempfile.TemporaryDirectory(prefix='harbor-docker-') as docker_config:
        env = dict(os.environ, DOCKER_CONFIG=docker_config)

        def docker(*arguments, capture=False):
            result = subprocess.run(['docker', *arguments], env=env, check=True,
                                    stdout=subprocess.PIPE if capture else None, text=True)
            return result.stdout if capture else None

        subprocess.run(['docker', 'login', HOST, '-u', credentials['name'], '--password-stdin'],
                       input=credentials['secret'] + '\n', text=True, env=env, check=True)
        docker('tag', args.image, staging + ':' + args.tag)
        docker('push', staging + ':' + args.tag)
        image = json.loads(docker('image', 'inspect', staging + ':' + args.tag, capture=True))[0]
        digests = {d.split('@', 1)[1] for d in image.get('RepoDigests', []) if d.startswith(staging + '@')}
        if len(digests) != 1:
            raise RuntimeError('Cannot determine the exact pushed digest')
        digest = digests.pop()
        wait_scan('staging', digest)
        docker('pull', staging + '@' + digest)
        docker('tag', staging + '@' + digest, release + ':' + args.tag)
        docker('push', release + ':' + args.tag)
        destination = artifact('release', args.tag)
        if destination.get('digest') != digest:
            raise RuntimeError('Release digest differs from the scanned staging digest')
        wait_scan('release', digest)
    record = {'image': release + '@' + digest, 'tag': args.tag,
              'source_image': staging + '@' + digest, 'scan_threshold': 'High'}
    evidence = BASE / 'evidence'
    evidence.mkdir(mode=0o700, exist_ok=True)
    (evidence / (args.repository + '-' + args.tag + '.json')).write_text(json.dumps(record, indent=2) + '\n')
    print('APPROVED_IMAGE=' + record['image'])


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError) as error:
        raise SystemExit(str(error))
