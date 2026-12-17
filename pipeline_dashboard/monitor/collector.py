"""Poll one existing CloudWatch Logs group into SQLite, independently of browser sessions."""
import datetime
import json
import os
import sqlite3
import time
from pathlib import Path
from urllib.request import Request, urlopen

import boto3
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.config import Config
from botocore.exceptions import ClientError
from cloud_view import DB, HEALTH, classify

ROOT = Path('/opt/harbor-push-trigger')
SETTINGS = json.loads(Path('/etc/aws-pipeline-monitor.json').read_text())
GROUP = SETTINGS['group']
MB = 1024 * 1024
DAY = 86400
BILLING = DB.with_name('allowance.json')


def atomic(path, value):
    temp = path.with_suffix('.tmp')
    temp.write_text(json.dumps(value))
    os.replace(temp, path)


def status(state, **values):
    atomic(HEALTH, dict(state=state, group=GROUP, region=SETTINGS['region'],
                        checked_at=int(time.time()), **values))


def verify_budget(session):
    """Use free Billing APIs. The VM's older SDK needs a signed request for the newer plan API."""
    free = session.client('freetier', region_name='us-east-1')
    url = 'https://freetier.us-east-1.api.aws/'
    req = AWSRequest(method='POST', url=url, data=b'{}', headers={
        'Content-Type':'application/x-amz-json-1.0', 'X-Amz-Target':'AWSFreeTierService.GetAccountPlanState'})
    SigV4Auth(session.get_credentials().get_frozen_credentials(), 'freetier', 'us-east-1').add_auth(req)
    with urlopen(Request(url, data=b'{}', headers=dict(req.headers.items())), timeout=10) as response:
        plan = json.load(response)
    if (plan.get('accountPlanType'), plan.get('accountPlanStatus')) != ('FREE','ACTIVE'):
        raise ValueError('Account is outside the active Free plan')
    end = plan['accountPlanExpirationDate']
    if not isinstance(end,(int,float)):
        end = datetime.datetime.fromisoformat(end.replace('Z','+00:00')).timestamp()
    usage = []
    for p in free.get_paginator('get_free_tier_usage').paginate():
        usage.extend(row for row in p['freeTierUsages'] if row['service'] == 'AmazonCloudWatch')
    ingestion = [r for r in usage if 'DataProcessing-Bytes' in r['usageType'] and r['unit'].lower() == 'gb']
    if not ingestion or any(r['actualUsageAmount'] >= 0.8 * r['limit'] for r in usage):
        raise ValueError('CloudWatch Free Tier headroom is unavailable or below 20%')
    return {'until': min(time.time()+900, end), 'ingestion_gb':sum(r['actualUsageAmount'] for r in ingestion),
            'checked_at':int(time.time())}


def main():
    os.umask(0o077)
    keys = json.loads((ROOT / 'aws-credentials.json').read_text())
    session = boto3.Session(aws_access_key_id=keys['access_key'], aws_secret_access_key=keys['secret_key'], region_name=SETTINGS['region'])
    network = Config(connect_timeout=4, read_timeout=12, retries={'max_attempts':0})
    db = sqlite3.connect(str(DB))
    db.executescript("""PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, stamp INTEGER, ingested INTEGER,
          stream TEXT, raw TEXT, run TEXT, view TEXT);
        CREATE INDEX IF NOT EXISTS release_time ON events(run,stamp);
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);
        CREATE TABLE IF NOT EXISTS budget(month TEXT PRIMARY KEY,calls INTEGER,bytes INTEGER);""")
    def get(k, fallback):
        row = db.execute('SELECT v FROM meta WHERE k=?',(k,)).fetchone()
        return json.loads(row[0]) if row else fallback
    def put(k,v):
        db.execute('INSERT OR REPLACE INTO meta VALUES(?,?)',(k,json.dumps(v)))
    allowance = {}
    while True:
        try:
            now = time.time()
            if allowance.get('until',0) <= now + 360:
                allowance = verify_budget(session)
                atomic(BILLING,allowance)
            if allowance['until'] <= now:
                raise ValueError('Free plan expired')
            month = time.strftime('%Y-%m',time.gmtime(now))
            now_ms = int(now*1000)
            last = get('through',0)
            window = get('window',None)
            if not window:
                reconcile = now - get('reconciled',0) >= DAY
                start = now_ms - 14*DAY*1000 if reconcile else last-180000
                window = {'start':max(0,start),'end':now_ms,'full':reconcile}
            with db:
                db.execute('INSERT OR IGNORE INTO budget VALUES(?,0,0)',(month,))
                calls, size = db.execute('SELECT calls,bytes FROM budget WHERE month=?',(month,)).fetchone()
                if calls >= 100000 or size + 4*MB > 128*MB:
                    raise ValueError('Monthly local polling limit reached')
                # Reserve a whole response before the request, including failures or crashes.
                db.execute('UPDATE budget SET calls=calls+1,bytes=bytes+? WHERE month=?',(4*MB,month))
                put('window',window)
            args = dict(logGroupName=GROUP,startTime=window['start'],endTime=window['end'],limit=500)
            if window.get('token'):
                args['nextToken'] = window['token']
            try:
                # Open a fresh HTTPS connection after idle periods.
                logs = session.client('logs',config=network)
                try:
                    page = logs.filter_log_events(**args)
                finally:
                    logs.close()
            except ClientError as exc:
                if window.get('token') and exc.response['Error']['Code']=='InvalidParameterException':
                    window.pop('token')
                    with db: put('window',window)
                raise
            header = page['ResponseMetadata']['HTTPHeaders']
            # Track response payload plus a conservative allowance for normal request overhead.
            actual = int(header.get('content-length') or len(json.dumps(page).encode()))+1024
            with db:
                for e in page['events']:
                    view = classify(e['message'])
                    db.execute('INSERT OR IGNORE INTO events VALUES(?,?,?,?,?,?,?)',(
                        e['eventId'],e['timestamp'],e['ingestionTime'],e['logStreamName'],e['message'],view.get('run',''),json.dumps(view)))
                db.execute('UPDATE budget SET bytes=bytes-?+? WHERE month=?',(4*MB,actual,month))
                if page.get('nextToken'):
                    window['token']=page['nextToken']
                    put('window',window)
                else:
                    put('through',window['end'])
                    if window['full']: put('reconciled',now)
                    put('window',None)
            status('Polling',through=get('through',0),calls=calls+1,bytes=size+actual,
                   count=db.execute('SELECT count(*) FROM events').fetchone()[0],allowance=allowance)
            if not page.get('nextToken'):
                # Scan more often when the Harbor watcher has begun processing a new release.
                hot = now - (ROOT/'state.json').stat().st_mtime < 240
                for elapsed in range(60):
                    marker=DB.with_name('scanned-release-active')
                    if elapsed>=6 and (hot or (marker.exists() and time.time()-marker.stat().st_mtime<240)):
                        break
                    time.sleep(1)
        except Exception as exc:
            reason = exc.response['Error']['Code'] if isinstance(exc,ClientError) else (str(exc) if isinstance(exc,ValueError) else type(exc).__name__)
            status('Paused',reason=reason)
            time.sleep(10 if reason in ('ConnectionClosedError','ReadTimeoutError') else 60)


if __name__ == '__main__':
    main()
