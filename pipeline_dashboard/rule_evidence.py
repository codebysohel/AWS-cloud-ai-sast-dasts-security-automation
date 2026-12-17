"""Project rule outcomes, keyed by the actual run. Never read or return secret scan matches."""
import hashlib
import json
import re
import time
from pathlib import Path
from datetime import datetime, timezone
import registry_trial

SOURCES = Path('/opt/harbor-push-trigger/source-reports')
RECEIPTS = Path('/var/lib/secure-encryption-rule-export')
STEPS = [('01-tests','Application tests'),('02-gitleaks','Gitleaks'),('03-bandit','Bandit'),('04-pip-audit','pip-audit')]
POLICY = {}


def policy():
    """Read only staging security settings. Refresh once a minute across dashboard polls."""
    if time.monotonic() >= POLICY.get('expires',0):
        try:
            meta=registry_trial.harbor_api('/projects/staging')['metadata']
            values={k:meta.get(k) for k in ('auto_scan','prevent_vul','severity','public')}
        except Exception:
            values={'status':'Harbor project metadata unavailable'}
        POLICY.update(expires=time.monotonic()+60,values=values)
    return POLICY['values']


def catalog():
    pairs=[]
    for f in registry_trial.ROOT.glob('*.json'):
        if re.fullmatch('[a-f0-9]{32}',f.stem):
            d=json.loads(f.read_text())
            pairs.append((dict(id=f.stem,label=d['route'].upper()+' · '+f.stem[:10],time=d['started']),f))
    for f in registry_trial.ROOT.glob('*.demo.json'):
        d=json.loads(f.read_text())
        pairs.append((dict(id=d['id'],label='Gitleaks fixture - '+d['id'][:10],time=d['started']),f))
    for f in SOURCES.glob('*/results.json'):
        if re.fullmatch('[a-f0-9]{64}',f.parent.name):
            d=json.loads(f.read_text())
            stamp=datetime.fromtimestamp(f.stat().st_mtime,timezone.utc).isoformat()
            pairs.append((dict(id=f.parent.name,label='Source · '+d['tag'],time=stamp),f))
    watcher=Path('/opt/harbor-push-trigger/state.json')
    if watcher.exists():
        for key,record in json.loads(watcher.read_text()).get('events',{}).items():
            digest,tag=key.split('|',1)
            if record.get('status')=='baseline':continue
            ident='w'+hashlib.sha256(key.encode()).hexdigest()
            pairs.append((dict(id=ident,label='Release · '+tag,time=record['first_seen'],key=key),watcher))
    return sorted(pairs,key=lambda pair:pair[0]['time'],reverse=True)


def evidence(entry,path):
    data=json.loads(path.read_text())
    rows=[]
    def add(rule,status,detail):
        rows.append(dict(rule=rule,status=status,detail=detail))
    findings=[]
    if path.name=='state.json':
        data=data['events'][entry['key']]
        digest,tag=entry['key'].split('|',1)
        data=dict(data,digest=digest,tag=tag)
        kind='Release';overall=data.get('status','pending');complete=overall in ('passed','blocked')
        for field,title in [('report','Staging Trivy gate'),('release_report','Release Trivy gate')]:
            report=data.get(field) or {}
            if not report:
                add(title,'NO RESULT','No completed scan summary stored');continue
            from runpy import run_path
            check=run_path('/opt/harbor-local/tools/gate.py')['check_report']
            try:
                check(report)
                status='PASSED'
            except (RuntimeError,TypeError,ValueError):
                status='TRIGGERED'
            add(title,status,'Scan '+str(report.get('scan_status'))+' · severity '+str(report.get('severity'))+
                ' · counts '+json.dumps((report.get('summary') or {}).get('summary')))
        sc=data.get('source_checks')
        add('Source gate','PASSED' if sc=='passed' else 'FAILED' if data.get('reason')=='source checks failed' else 'NO RESULT',
            'Individual tool outcomes are available under the matching Source tag.')
        cloud=data.get('cloud') or {}
        add('ECR digest verification','PASSED' if cloud.get('ecr_verified') and cloud.get('digest')==digest else 'NO RESULT',cloud.get('ecr_image','No verified upload recorded'))
        ps=cloud.get('pipeline_status')
        add('CodePipeline execution',{'Succeeded':'PASSED','Failed':'FAILED'}.get(ps,ps or 'NO RESULT'),cloud.get('execution_id','No execution recorded'))
    elif data.get('route')=='scanned':
        kind='SCANNED';overall=data['state'];complete=bool(data.get('finished'));rows=data.get('checks') or [dict(rule='Release',status='WAITING',detail='Starting scanner')]
    elif path.name.endswith('.demo.json'):
        kind=data['kind'];overall=data['state'];complete=True;rows=data['rules']
    elif path.name=='results.json':
        kind='Source'
        overall=data['status']
        complete=overall in ('passed','failed')
        steps=data.get('steps',{})
        failure=data.get('reason','')
        for name in ['Runtime user 10001:10001','Maintained source SHA-256']:
            hit=('expected non-root' in failure if name.startswith('Runtime') else 'does not match maintained source' in failure)
            evidence_ok=bool(steps) or overall=='passed' or (name.startswith('Runtime') and 'maintained source' in failure)
            add(name,'TRIGGERED' if hit else 'PASSED' if evidence_ok else 'NO RESULT',failure if hit else 'Verified before tool execution' if evidence_ok else 'No completed check recorded')
        for key,label in STEPS:
            rc=steps.get(key,{}).get('exit_code')
            add(label,'NO RESULT' if rc is None else 'PASSED' if rc==0 else 'FAILED',
                'Exit '+str(rc)+' · '+str(path.parent/(key+'.log')) if rc is not None else 'No exit status recorded')
    else:
        kind=data['route'].upper();overall=data['state'];complete=bool(data.get('finished'))
        events=data['events']
        def event(source):return next((e for e in reversed(events) if e['source']==source),{})
        if kind=='HARBOR':
            scan=path.with_suffix('.scan.json')
            if scan.exists():
                raw=next(iter(json.loads(scan.read_text()).values()))
                findings=[{k:v.get(k) for k in ('id','package','version','fix_version','severity')} for v in raw.get('vulnerabilities',[])]
            add('Scan on push','OBSERVED' if event('Harbor / Trivy') else 'NO RESULT',event('Harbor / Trivy').get('message','Awaiting artifact scan'))
            add('Trivy vulnerability matches','TRIGGERED' if findings else 'PASSED' if scan.exists() else 'NO RESULT',
                ', '.join(str(x['id']) for x in findings) or 'No recorded matches')
            decision=event('Security gate').get('message','')
            add('Registry promotion threshold','TRIGGERED' if decision.startswith('Blocked:') else 'PASSED' if decision else 'NO RESULT',decision or 'No decision recorded')
            http=[x['status'] for x in data.get('registryLogs',[]) if x['method'] in ('HEAD','GET')]
            add('Harbor pull restriction','TRIGGERED' if '412' in http else 'PERMITTED' if data.get('pull')=='Pull permitted' else 'NO RESULT',
                'HTTP '+', '.join(http) if http else data.get('pull','No pull observation'))
        else:
            ev=event('AWS ECR API') or event('ECR registry')
            add('Direct Docker push' if data.get('transport')=='docker push' else 'ECR manifest registration','DENIED' if overall=='ACCESS DENIED' else 'ACCEPTED' if ev and (overall=='ACCEPTED' or data.get('ecrVerdict')=='ACCEPTED') else overall,
                (ev.get('message') or 'Awaiting API response').splitlines()[-1]+' '+ev.get('requestId',''))
            add('ECR vulnerability scan','NO RESULT',data.get('cveVerdict','No scan report'))
            if data.get('pairId'):
                proof=data.get('ec2Receipt',{})
                add('EC2 isolated marker',proof.get('status','WAITING' if not complete else 'NO RESULT'),proof.get('detail','Awaiting matching CloudWatch receipt'))
            if data.get('transport')=='docker push' and overall in ('ACCESS DENIED','PUSH FAILED'):
                add('EC2 deployment','SKIPPED','Registry upload failed. No ECR image was available to deploy.')
    receipt=RECEIPTS/(entry['id']+'.json')
    return dict(id=entry['id'],kind=kind,tag=data.get('tag'),digest=data.get('digest'),state=overall,complete=complete,
                rules=rows,findings=findings,path=str(path),receipt=json.loads(receipt.read_text()) if receipt.exists() else None)


def view(which):
    pairs=catalog()
    selected=next(((e,p) for e,p in pairs if e['id']==which),None) if which else next(((e,p) for e,p in pairs if e['label'].startswith('HARBOR')),None)
    import ast
    src=Path('/opt/harbor-local/tools/gate.py').read_text()
    gate=next(ast.get_source_segment(src,n) for n in ast.parse(src).body if isinstance(n,ast.FunctionDef) and n.name=='check_report')
    detail=evidence(*selected) if selected else None
    if detail:
        import sqlite3
        try:
            with sqlite3.connect('file:/var/log/aws-pipeline/events.sqlite3?mode=ro',uri=True,timeout=2) as db:
                records=db.execute("""SELECT stamp,raw FROM events WHERE json_valid(raw) AND
                    CASE WHEN json_valid(raw) THEN json_extract(raw,'$.schema') END='secure-encryption.rules.v1'
                    AND CASE WHEN json_valid(raw) THEN json_extract(raw,'$.run') END=? ORDER BY stamp DESC,rowid DESC LIMIT 150""",(detail['id'],)).fetchall()
            detail['cloudRules']={}
            for stamp,raw in records:
                event=json.loads(raw)
                detail['cloudRules'].setdefault(event['rule'],dict(status=event['status'],time=stamp))
        except (sqlite3.Error,OSError):
            detail['cloudUnavailable']=True
    return dict(runs=[e for e,p in pairs],policy=policy(),gate=gate,selected=detail)

