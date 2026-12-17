"""Unified local audit archive and dashboard read model. Event IDs make repeat reads idempotent."""
import json
import sqlite3
import sys
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path

DB=Path('/var/lib/secure-encryption-guardrail/audit.sqlite3')

def ingest(b):
    with closing(sqlite3.connect(str(DB),timeout=10)) as d:
        d.executescript("""PRAGMA journal_mode=WAL;
          CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, stamp TEXT,pillar TEXT,data TEXT);
          CREATE INDEX IF NOT EXISTS guard_time ON events(stamp);
          CREATE TABLE IF NOT EXISTS snapshot(id INTEGER PRIMARY KEY,data TEXT);""")
        with d:
            previous=d.execute('SELECT data FROM snapshot WHERE id=1').fetchone()
            old=json.loads(previous[0]) if previous else {}
            prior={(p['type'],p['name']):p for p in old.get('principals',[])}
            events=b.pop('events')
            for p in b['principals']:
                before=prior.get((p['type'],p['name']))
                if before==p:continue
                diff=[k for k in p if before is not None and before.get(k)!=p[k]]
                events.append(dict(id='inventory:'+b['time']+':'+p['type']+':'+p['name'],timestamp=b['time'],region='global',
                    accountId=b['account'],pillar='IDENTITY',resourceType='IAM_'+p['type'].upper(),resourceName=p['name'],
                    principal='Ubuntu audit role',eventName='IAM inventory drift' if before else 'IAM inventory baseline',
                    actionTaken='AUDIT',status=p['boundaryStatus'],source='IAM inventory',
                    level='PRIVILEGE' if p['risk'] else ('REVIEW' if p['boundaryStatus']=='UNBOUNDED' or diff else 'INFO'),
                    details={'changedFields':diff,'allowedChecks':p['allowed'],'mfa':p['mfa']}))
            before_count=d.total_changes
            d.executemany('INSERT OR IGNORE INTO events VALUES(?,?,?,?)',[(e['id'],e['timestamp'],e['pillar'],json.dumps(e)) for e in events])
            added=d.total_changes-before_count
            d.execute('INSERT OR REPLACE INTO snapshot VALUES(1,?)',(json.dumps(b),))
    return added

def snapshot():
    with closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=2)) as d:
        d.execute('BEGIN')
        result=json.loads(d.execute('SELECT data FROM snapshot WHERE id=1').fetchone()[0])
        result['events']=[json.loads(r[0]) for r in d.execute('SELECT data FROM events ORDER BY stamp DESC,id DESC LIMIT 200')]
        result['counts']=dict(d.execute('SELECT pillar,count(*) FROM events GROUP BY pillar'))
        result['total']=sum(result['counts'].values())
        result['delivered']=d.execute('SELECT count(*) FROM delivered').fetchone()[0] if d.execute("SELECT name FROM sqlite_master WHERE name='delivered'").fetchone() else 0
        result['stale']=(datetime.now(timezone.utc)-datetime.fromisoformat(result['time'])).total_seconds()>900
        return result

def recent(pillar,limit):
    with closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)) as d:
        return [json.loads(r[0]) for r in d.execute("SELECT data FROM events WHERE (?='' OR pillar=?) ORDER BY stamp DESC,id DESC LIMIT ?", (pillar,pillar,limit))]


if __name__=='__main__':
    if sys.argv[1:]==['ingest']:
        print('Committed',ingest(json.load(sys.stdin)),'new audit records')
    elif sys.argv[1:]==['publish']:
        from publish import publish
        publish()
    elif sys.argv[1:]==['append']:
        rows=json.load(sys.stdin)
        if not rows:raise SystemExit('No structured application records')
        with sqlite3.connect(str(DB)) as d:
            d.executemany('INSERT OR IGNORE INTO events VALUES(?,?,?,?)',[(e['id'],e['timestamp'],e['pillar'],json.dumps(e)) for e in rows])
            print('Committed',d.total_changes,'application records')
    else:
        b=snapshot();print(json.dumps({k:b[k] for k in ('time','counts','total','stale')},indent=2))
