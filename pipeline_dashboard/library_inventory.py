"""Inventory the verified application source and its current container without importing host application code."""
import ast
import hashlib
import json
import subprocess
from pathlib import Path
from datetime import datetime, timezone

SOURCE = Path('/home/hck/secure-encryption/app')
CONTAINER = 'secure-encryption-app'


def operational_context():
    """Read sanitized existing Harbor and CloudWatch evidence as unrelated operational context."""
    from cloud_view import snapshot
    cloud = snapshot()
    state = json.loads(Path('/opt/harbor-push-trigger/state.json').read_text())
    records = []
    for key, value in sorted(state['events'].items(), key=lambda item:item[1].get('first_seen',''), reverse=True)[:5]:
        report = value.get('report', {})
        records.append(dict(tag=key.split('|',1)[-1], status=value.get('status'), scanStatus=value.get('scan_status'),
            digest=key.split('|',1)[0], firstSeen=value.get('first_seen'), severity=report.get('severity'),
            summary=report.get('summary'), cloudStatus=value.get('cloud',{}).get('pipeline_status')))
    return dict(watcher='/opt/harbor-push-trigger/state.json', archive='/var/log/aws-pipeline/events.sqlite3',
                scans=records, cloudEvents=cloud['events'][:12], health=cloud['health'],
                attribution='Existing operational evidence. Unrelated to this local lab run.')


def inventory():
    """Read every source import, lock pin, and installed runtime distribution from the existing container."""
    imports = {}
    fingerprints = {}
    for path in sorted(SOURCE.glob('*')):
        if not path.is_file():
            continue
        fingerprints[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        if path.suffix == '.py':
            nodes = ast.walk(ast.parse(path.read_text()))
            names = []
            for node in nodes:
                if isinstance(node, ast.Import):
                    names.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names.append(node.module)
            imports[path.name] = sorted(set(names))
    probe = """import importlib.metadata as m,json,sys,boto3
print(json.dumps(dict(python=sys.version.split()[0],target=boto3.__file__,libraries=sorted([dict(name=d.metadata['Name'],version=d.version,modules=[k for k,v in m.packages_distributions().items() if d.metadata['Name'] in v]) for d in m.distributions()],key=lambda x:x['name'].lower()))))"""
    result = json.loads(subprocess.check_output(['docker', 'exec', CONTAINER, 'python', '-c', probe], text=True, timeout=30))
    image = subprocess.check_output(['docker', 'inspect', CONTAINER, '--format', '{{.Image}}'], text=True, timeout=10).strip()
    result.update(source=str(SOURCE), container=CONTAINER, image=image, imports=imports,
                  pins=(SOURCE/'requirements.lock').read_text().splitlines(), fingerprints=fingerprints,
                  collected=datetime.now(timezone.utc).isoformat())
    return result
