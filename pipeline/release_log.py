"""Publish small, bounded service acknowledgements to the existing deployment log group."""
import hashlib
import json
import sqlite3
import time
from pathlib import Path
from botocore.config import Config

BASE = Path('/var/log/aws-pipeline')


def ticket(digest, tag):
    """Admit at most 100 distinct releases a month while the collector confirms Free Tier headroom."""
    try:
        permit = json.loads((BASE/'allowance.json').read_text())
        if permit['until'] <= time.time(): return {}
        run = hashlib.sha256((digest+'|'+tag).encode()).hexdigest()
        month = time.strftime('%Y-%m',time.gmtime())
        with sqlite3.connect(str(BASE/'release-budget.sqlite3'),timeout=1) as db:
            db.execute('CREATE TABLE IF NOT EXISTS tickets(month TEXT,run TEXT,PRIMARY KEY(month,run))')
            db.execute('BEGIN IMMEDIATE')
            existing = db.execute('SELECT 1 FROM tickets WHERE month=? AND run=?',(month,run)).fetchone()
            if not existing and db.execute('SELECT count(*) FROM tickets WHERE month=?',(month,)).fetchone()[0] >= 100:
                return {}
            db.execute('INSERT OR IGNORE INTO tickets VALUES(?,?)',(month,run))
        return dict(run=run, tag=tag, until=permit['until'])
    except (OSError,ValueError,KeyError,sqlite3.Error):
        return {}


def emit(session, marker, record, service, state, action, **details):
    """Emit an acknowledgement after its real AWS response. Telemetry failure never changes deployment."""
    if not marker: return
    try:
        cfg = json.loads(Path('/etc/aws-pipeline-monitor.json').read_text())
        event = dict(schema='secure-encryption.release.v1',run=marker['run'],tag=marker['tag'],
                     digest=record['digest'],service=service,state=state,action=action,**details)
        client = session.client('logs',config=Config(connect_timeout=3,read_timeout=4,retries={'max_attempts':0}))
        client.put_log_events(logGroupName=cfg['group'],logStreamName=cfg['stream'],
                              logEvents=[{'timestamp':int(time.time()*1000),'message':json.dumps(event)}])
    except Exception as exc:
        import sys
        print('CloudWatch acknowledgement unavailable ('+type(exc).__name__+')',file=sys.stderr)
