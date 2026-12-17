"""Read analytics from the collector's existing SQLite archive. No AWS calls."""
import json
import sqlite3
import time
from contextlib import closing
from collections import Counter
from cloud_view import DB, HEALTH, SERVICES

LEVELS = ('INFO', 'SUCCESS', 'WARN', 'ERROR', 'STATE_CHANGE')
# The archive carries workflow states, not logging levels. Keep this mapping explicit.
FIELDS = """SELECT rowid AS seq,id,stamp,ingested,run,stream,view,
    json_extract(view,'$.service') AS service, json_extract(view,'$.state') AS state,
    json_extract(view,'$.action') AS action,
    CASE WHEN json_extract(view,'$.error') IS NOT NULL OR json_extract(view,'$.state')='Failed' THEN 'ERROR'
         WHEN json_extract(view,'$.state') IN ('Cancelled','Stopped','Superseded') THEN 'WARN'
         WHEN json_extract(view,'$.state') IN ('Succeeded','Verified') THEN 'SUCCESS'
         WHEN json_extract(view,'$.state')='Running' THEN 'STATE_CHANGE' ELSE 'INFO' END AS level
    FROM events"""
SCOPES = {15: 60000, 60: 300000, 1440: 3600000}


def unpack(row):
    return dict(json.loads(row['view']), id=row['id'], seq=row['seq'], time=row['stamp'],
                ingested=row['ingested'], stream=row['stream'], level=row['level'])


def read(minutes, run, cursor, service, level, action, bucket, runtime, flow_run_filter):
    """Use one DB snapshot for charts, row-level evidence and the append watermark."""
    now = int(time.time()*1000)
    step = SCOPES[minutes]
    start = now-minutes*60000
    first = start//step*step
    try:
        health = json.loads(HEALTH.read_text())
        if now/1000-health['checked_at'] > 150:
            health['state'] = 'Stale'
    except (ValueError, KeyError, OSError):
        health = {'state':'Waiting for collector'}
    with closing(sqlite3.connect(DB.as_uri()+'?mode=ro', uri=True, timeout=2)) as db:
        db.row_factory = sqlite3.Row
        db.execute('BEGIN')
        watermark = db.execute('SELECT coalesce(max(rowid),0) FROM events').fetchone()[0]
        baseline = watermark if cursor < 0 or cursor > watermark else cursor
        scope = 'ingested BETWEEN ? AND ?'
        args = [start,now]
        if run:
            scope += ' AND run=?'
            args.append(run)
        query = 'WITH parsed AS ('+FIELDS+'), scoped AS (SELECT * FROM parsed WHERE '+scope+') '
        source = " FROM scoped WHERE service IN ('ECR','CodePipeline','EC2')"
        counts = dict.fromkeys(SERVICES,0)
        arrivals = counts.copy()
        severity = {s:dict.fromkeys(LEVELS,0) for s in SERVICES}
        buckets = {t:counts.copy() for t in range(first,now//step*step+1,step)}
        signatures = Counter()
        hot = {'sig':set(),'bucket':set(),'level':set()}
        for r in db.execute(query+'SELECT service,level,action,(ingested/?)*? AS slot,count(*) AS n, sum(seq>?) AS added'+source+' GROUP BY service,level,action,slot',args+[step,step,baseline]):
            s,lv,a,t,n,added = r
            counts[s] += n
            severity[s][lv] += n
            buckets[t][s] += n
            signatures[a] += n
            arrivals[s] += added
            if added:
                hot['sig'].add(a); hot['bucket'].add(t); hot['level'].add(s+' '+lv)
        rate = db.execute(query+'SELECT count(*)'+source+' AND ingested>?', args+[now-60000]).fetchone()[0]
        runs = [dict(r) for r in db.execute("SELECT run,json_extract(view,'$.tag') AS tag,max(stamp) AS last FROM events WHERE run<>'' GROUP BY run ORDER BY last DESC LIMIT 50")]
        flow_run = run or db.execute(query+"SELECT run FROM scoped WHERE run<>'' ORDER BY stamp DESC,seq DESC LIMIT 1",args).fetchone()
        if isinstance(flow_run, sqlite3.Row):
            flow_run = flow_run[0]
        flow = {}
        if flow_run:
            for s in SERVICES:
                # Lambda can retry an action after CodePipeline has already closed the execution.
                priority = """CASE WHEN service='CodePipeline' AND json_extract(view,'$.execution') IS NOT NULL
                    AND state IN ('Succeeded','Failed','Cancelled','Superseded','Stopped') THEN 1 ELSE 0 END"""
                r = db.execute(query+'SELECT *,count(*) OVER() AS n,sum(seq>?) OVER() AS added FROM scoped WHERE run=? AND service=? ORDER BY '+priority+' DESC,stamp DESC,seq DESC LIMIT 1',args+[baseline,flow_run,s]).fetchone()
                if r:
                    flow[s] = dict(unpack(r), count=r['n'], added=r['added'])
        clause = " FROM scoped WHERE service='Runtime'" if runtime else source
        feed_query = query
        filters = list(args)
        if runtime:
            feed_query = 'WITH parsed AS ('+FIELDS+'), scoped AS (SELECT * FROM parsed WHERE ingested BETWEEN ? AND ?) '
            filters = [start,now]
        if flow_run_filter:
            clause += ' AND run=?'
            filters.append(flow_run_filter)
        for name,value in [('service',service),('level',level),('action',action)]:
            if value:
                clause += ' AND '+name+'=?'
                filters.append(value)
        if bucket >= 0:
            clause += ' AND ingested>=? AND ingested<?'
            filters.extend([bucket,bucket+step])
        total_rows = db.execute(feed_query+'SELECT count(*)'+clause,filters).fetchone()[0]
        feed = [unpack(r) for r in db.execute(feed_query+'SELECT *'+clause+' ORDER BY ingested DESC,seq DESC LIMIT 100',filters)]
        return dict(health=health, now=now, start=start, step=step, cursor=watermark, baseline=baseline,
                    services=counts, arrivals=arrivals, severity=severity, rate=rate,
                    buckets=[dict(time=t,counts=v) for t,v in buckets.items()],
                    signatures=signatures.most_common(8), hot={k:sorted(v) for k,v in hot.items()},
                    flow=flow, runs=runs, feed=feed, matched=total_rows)
