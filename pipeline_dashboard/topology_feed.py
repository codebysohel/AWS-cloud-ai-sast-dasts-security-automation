"""Read local registry evidence. No registry writes, AWS credentials or network calls."""
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from cloud_view import DB, HEALTH

WATCHER = Path('/opt/harbor-push-trigger/state.json')
DIGEST = re.compile(r'sha256:[a-f0-9]{64}')


def snapshot():
    rows, approvals, health, transitions = [], {}, {}, []
    try:
        records = json.loads(WATCHER.read_text())['events']
        for key, item in records.items():
            digest, tag = key.split('|', 1)
            if not DIGEST.fullmatch(digest):
                continue
            ticket = hashlib.sha256(key.encode()).hexdigest()
            cloud = item.get('cloud') or {}
            if item.get('source_checks') == 'passed' and item.get('release_tag'):
                repo = cloud.get('ecr_image', '').split('@')[0].partition('/')[2]
                approvals[ticket] = (tag, digest, repo)
            report = item.get('report') or {}
            message = item.get('reason') or item.get('status','Waiting')
            # Publish the source gate's specific recorded integrity finding only.
            mismatch = 'pushed image does not match maintained source:' in item.get('source_output','')
            counts = (report.get('summary') or {}).get('summary') or {}
            rows.append(dict(id='harbor:'+ticket, time=report.get('end_time') or item.get('first_seen'),
                source='Harbor / Trivy', tag=tag, digest=digest, severity='critical' if mismatch else 'info',
                message='Source gate: maintained file hash mismatch' if mismatch else
                '{} · scan {} · High {} / Critical {} · {}'.format(tag, item.get('scan_status','pending'),
                counts.get('High',0) if report else '—', counts.get('Critical',0) if report else '—', message)))
        health['Harbor'] = 'Watcher read'
    except (ValueError, OSError, KeyError, TypeError):
        health['Harbor'] = 'Watcher unavailable'
    try:
        with sqlite3.connect(DB.as_uri()+'?mode=ro', uri=True, timeout=2) as conn:
            records = conn.execute("""SELECT id,stamp,view FROM events WHERE json_extract(view,'$.service')='ECR'
                                      ORDER BY stamp DESC LIMIT 100""")
            for eid, stamp, raw in records:
                event = json.loads(raw)
                expected = approvals.get(event.get('run'))
                actual = event.get('digest','')
                comparable = (expected and expected[0] == event.get('tag') and expected[2]
                              and expected[2] == event.get('repository') and DIGEST.fullmatch(actual))
                mismatch = bool(comparable and actual != expected[1])
                check = ('digest mismatch with Harbor release' if mismatch else 'digest matches Harbor release') if comparable else 'release correlation unavailable'
                rows.append(dict(id='ecr:'+eid, time=datetime.fromtimestamp(stamp/1000,timezone.utc).isoformat(),
                    source='AWS ECR', tag=event.get('tag'), digest=actual, severity='critical' if mismatch else 'info',
                    message='{} · {} · {}'.format(event.get('action'), event.get('tag'), check)))
            recent = conn.execute("""SELECT id,stamp,view FROM events WHERE run!='' ORDER BY stamp DESC LIMIT 100""")
            previous = {}
            for eid, stamp, raw in reversed(recent.fetchall()):
                ev = json.loads(raw)
                key, target = ev.get('run'), ev.get('service')
                node = {'ECR':'ecr','CodePipeline':'delivery','EC2':'ec2'}.get(target)
                if not key or not node:
                    continue
                source = previous.get(key)
                if (source,node) in {('ecr','delivery'),('delivery','ec2')}:
                    transitions.append(dict(id=eid, target=node, time=stamp))
                if node=='ecr' and ev.get('action') in ('Pushed and verified image','Verified existing approved image') and key in approvals and approvals[key]==(ev.get('tag'),ev.get('digest'),ev.get('repository')):
                    transitions.append(dict(id=eid,target='ecr',time=stamp))
                previous[key]=node
        health['ECR'] = 'Local archive read'
        collector = json.loads(HEALTH.read_text())
        age = datetime.now(timezone.utc).timestamp()-collector['checked_at']
        health['ECR'] += ' · '+('collector stale' if age>150 else str(collector['state']))
    except (OSError, sqlite3.Error, ValueError, KeyError, TypeError):
        health['ECR'] = 'Archive or collector unavailable'
    rows.sort(key=lambda r:r['time'] or '', reverse=True)
    return dict(rows=rows, health=health, transitions=transitions)

