"""Read the dashboard's local CloudWatch archive. This module never contacts AWS."""
import json
import sqlite3
import time
from pathlib import Path

DB = Path('/var/log/aws-pipeline/events.sqlite3')
HEALTH = DB.with_name('collector.json')
SERVICES = ('ECR', 'CodePipeline', 'EC2')
NAMESPACE = 'secure-encryption.release.v1'


def classify(raw):
    """Keep structured release fields and a safe summary of Lambda runtime lines."""
    try:
        m = json.loads(raw)
    except (ValueError, TypeError):
        m = None
    if isinstance(m, dict) and m.get('schema') == NAMESPACE and m.get('service') in SERVICES:
        if m.get('state') in ('Running', 'Verified', 'Succeeded', 'Failed', 'Stopped', 'Superseded', 'Cancelled'):
            keys = ('run', 'service', 'state', 'action', 'tag', 'digest', 'execution', 'command', 'job',
                    'instance', 'repository', 'request', 'error', 'pipeline')
            return {k: str(m[k])[:200] for k in keys if k in m}
    line = raw.strip()
    if line.startswith('Verified deployment: sha256:'):
        return {'service': 'EC2', 'state': 'Verified', 'action': 'Legacy EC2 deployment verified'}
    prefix = next((s for s in ('INIT_START', 'START', 'END', 'REPORT') if line.startswith(s + ' ')), None)
    return {'service': 'Runtime', 'action': ('Lambda ' + prefix) if prefix else 'Lambda application log'}


def snapshot(run=''):
    """Read the latest releases and their exact events from one consistent local snapshot."""
    try:
        health = json.loads(HEALTH.read_text())
        if time.time() - health['checked_at'] > 150:
            health['state'] = 'Stale'
    except (OSError, ValueError, KeyError):
        health = {'state': 'Waiting for collector'}
    result = {'health': health, 'runs': [], 'selected': '', 'events': [], 'runtime': []}
    if not DB.is_file():
        return result
    with sqlite3.connect(DB.as_uri() + '?mode=ro', uri=True, timeout=2) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        runs = db.execute("SELECT run,json_extract(view,'$.tag') AS tag,max(stamp) AS last FROM events WHERE run != '' GROUP BY run ORDER BY last DESC LIMIT 30").fetchall()
        result['runs'] = [dict(row) for row in runs]
        selected = run or (runs[0]['run'] if runs else '')
        result['selected'] = selected
        for field, key in [('events', selected), ('runtime', '')]:
            if field == 'events' and not selected:
                continue
            rows = db.execute('SELECT id,stamp,ingested,stream,view FROM events WHERE run=? ORDER BY stamp DESC,ingested DESC,rowid DESC LIMIT 100',(key,))
            result[field] = [dict(id=r['id'], time=r['stamp'], ingested=r['ingested'], stream=r['stream'], **json.loads(r['view'])) for r in rows]
    return result
