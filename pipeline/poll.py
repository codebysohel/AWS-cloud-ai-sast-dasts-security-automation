#!/usr/bin/env python3
"""Detect staging pushes and promote only images passing Harbor's scan policy."""
import base64
import datetime
import fcntl
import hashlib
import json
import os
import re
import runpy
import ssl
import subprocess
import tempfile
import urllib.parse
import urllib.error
import urllib.request
from pathlib import Path

HOST='192.168.81.132'
REPO='secure-encryption'
ROOT=Path('/opt/harbor-push-trigger')
HARBOR=Path('/opt/harbor-local')
ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
lock=open(ROOT/'lock','w')
fcntl.flock(lock,fcntl.LOCK_EX)
context=ssl.create_default_context(cafile=str(HARBOR/'cert/ca.crt'))
password=(HARBOR/'secrets/admin-password').read_text().strip()
auth='Basic '+base64.b64encode(('admin:'+password).encode()).decode()

def api(path):
    req=urllib.request.Request('https://'+HOST+'/api/v2.0'+path,headers={'Authorization':auth})
    with urllib.request.urlopen(req,context=context,timeout=30) as r:
        return json.load(r)

def save(path,obj):
    tmp=path.with_suffix('.tmp')
    tmp.write_text(json.dumps(obj,indent=2)+'\n')
    tmp.replace(path)

def artifacts():
    result=[]
    for page in range(1,101):
        items=api('/projects/staging/repositories/'+REPO+'/artifacts?with_tag=true&with_scan_overview=true&page_size=100&page='+str(page))
        result.extend(items)
        if len(items)<100:return result
    raise RuntimeError('Artifact listing exceeded safety limit')

def tags(items):
    for artifact in items:
        digest=artifact.get('digest','')
        if not re.fullmatch(r'sha256:[a-f0-9]{64}',digest):raise RuntimeError('Invalid artifact digest')
        for tag in artifact.get('tags') or []:
            name=tag.get('name','')
            if re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',name):
                yield artifact,name,digest+'|'+name

statefile=ROOT/'state.json'
state=json.loads(statefile.read_text()) if statefile.exists() else {'events':{}}
items=artifacts()
if not statefile.exists():
    for artifact,tag,key in tags(items):state['events'][key]={'status':'baseline'}
    save(statefile,state)
    print('Initialized baseline with',len(state['events']),'existing tags; only later pushes are processed.')
    raise SystemExit(0)

check=runpy.run_path(str(HARBOR/'tools/gate.py'))['check_report']
for artifact,tag,key in tags(items):
    if state['events'].get(key,{}).get('status') in ('passed','blocked','baseline'):continue
    event=state['events'].setdefault(key,{'status':'pending','first_seen':datetime.datetime.now(datetime.timezone.utc).isoformat()})
    reports=[v for k,v in (artifact.get('scan_overview') or {}).items() if k.startswith('application/vnd.security.vulnerability.report')]
    if len(reports)>1:
        event.update(status='blocked',reason='ambiguous scan reports');save(statefile,state);continue
    report=reports[0] if reports else {}
    status=report.get('scan_status','Pending')
    event['scan_status']=status
    if status in ('Error','Failed','Stopped'):
        event.update(status='blocked',reason='scanner '+status);save(statefile,state);continue
    if status!='Success':
        first=datetime.datetime.fromisoformat(event['first_seen'])
        if (datetime.datetime.now(datetime.timezone.utc)-first).total_seconds()>1800:
            event.update(status='blocked',reason='scan did not complete within 30 minutes')
        save(statefile,state);continue
    try:
        counts=check(report)
    except (RuntimeError,ValueError,TypeError) as exc:
        event.update(status='blocked',reason=str(exc),report=report);save(statefile,state);continue
    digest=artifact['digest']
    source_result=subprocess.run(['/usr/bin/python3',str(ROOT/'source-check.py'),digest,tag],
                                 text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if source_result.returncode:
        event.update(status='blocked',reason='source checks failed',source_output=source_result.stdout[-2000:],report=report)
        save(statefile,state)
        print('SOURCE BLOCKED',tag,flush=True)
        continue
    event['source_checks']='passed'
    release_tag='push-'+digest[7:19]+'-'+hashlib.sha256(tag.encode()).hexdigest()[:10]
    staging=HOST+'/staging/'+REPO
    release=HOST+'/release/'+REPO
    credentials=json.loads((HARBOR/'secrets/ci-robot.json').read_text())
    try:
        try:
            existing=api('/projects/release/repositories/'+REPO+'/artifacts/'+urllib.parse.quote(release_tag,safe=''))
        except urllib.error.HTTPError as exc:
            if exc.code != 404:raise
            existing=None
        if existing is not None and existing.get('digest')!=digest:
            raise RuntimeError('Immutable release tag points to another digest')
        if existing is None:
          with tempfile.TemporaryDirectory(prefix='harbor-push-auth-') as directory:
            env=dict(os.environ,DOCKER_CONFIG=directory)
            subprocess.run(['docker','login',HOST,'-u',credentials['name'],'--password-stdin'],input=credentials['secret']+'\n',text=True,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            for args in (['pull',staging+'@'+digest],['tag',staging+'@'+digest,release+':'+release_tag],['push',release+':'+release_tag]):
                subprocess.run(['docker']+args,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)
        result=api('/projects/release/repositories/'+REPO+'/artifacts/'+urllib.parse.quote(release_tag,safe='')+'?with_scan_overview=true')
        if result.get('digest')!=digest:raise RuntimeError('Release digest mismatch')
        release_reports=[v for k,v in (result.get('scan_overview') or {}).items() if k.startswith('application/vnd.security.vulnerability.report')]
        if len(release_reports)>1:raise RuntimeError('Ambiguous release scan reports')
        release_report=release_reports[0] if release_reports else {}
        release_status=release_report.get('scan_status','Pending')
        if release_status in ('Error','Failed','Stopped'):
            event.update(status='blocked',reason='release scanner '+release_status);save(statefile,state);continue
        if release_status!='Success':
            first=datetime.datetime.fromisoformat(event['first_seen'])
            if (datetime.datetime.now(datetime.timezone.utc)-first).total_seconds()>1800:
                event.update(status='blocked',reason='release scan did not complete within 30 minutes')
            else:event.update(status='release_scan_pending',reason='release scan '+release_status)
            save(statefile,state);continue
        try:check(release_report)
        except (RuntimeError,ValueError,TypeError) as exc:
            event.update(status='blocked',reason='release scan: '+str(exc),release_report=release_report);save(statefile,state);continue
        event.update(status='cloud_pending',counts=counts,digest=digest,release_tag=release_tag,
                     release_image=release+'@'+digest,report=report,release_report=release_report)
        save(statefile,state)
        cloud=json.loads(subprocess.check_output([str(ROOT/'aws-venv/bin/python'),str(ROOT/'cloud-submit.py'),digest,tag],text=True))
        event['cloud']=cloud
        if cloud['pipeline_status']=='Succeeded':event.update(status='passed',reason='AWS deployment verified by CodePipeline')
        elif cloud['pipeline_status'] in ('Failed','Stopped','Superseded'):
            event.update(status='blocked',reason='AWS pipeline '+cloud['pipeline_status'])
        print('GATE PASS',tag,digest,'AWS',cloud['pipeline_status'])
    except Exception as exc:
        event.update(status='retry',reason=str(exc))
        print('Promotion failed; will retry',tag,type(exc).__name__)
    save(statefile,state)
