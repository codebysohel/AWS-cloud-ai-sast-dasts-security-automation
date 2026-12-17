"""Run two fixed, metadata-only registry tests. Production deployment is outside both routes."""
import base64
import hashlib
import json
import os
import re
import runpy
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path('/var/lib/secure-encryption-registry-lab')
HARBOR = Path('/opt/harbor-local')
HOST = '192.168.81.132'
REPO = 's3-encryptor-scan-lab'
MIME = 'application/vnd.security.vulnerability.report; version=1.1'
ROUTES = ('harbor', 'ecr','scanned')


def now():
    return datetime.now(timezone.utc).isoformat()


def save(data):
    dest = ROOT / (data['id'] + '.json')
    temp = dest.with_suffix('.tmp')
    temp.write_text(json.dumps(data))
    temp.replace(dest)


def begin(route):
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    data = dict(id=uuid.uuid4().hex, route=route, state='RUNNING', started=now(), events=[])
    save(data)
    return data


def latest(pair_only=False):
    runs = []
    for route in ROUTES:
        found = [p for p in ROOT.glob('*.json') if len(p.stem)==32]
        for p in sorted(found, key=lambda p:p.stat().st_mtime, reverse=True):
            record = json.loads(p.read_text())
            if record['route']==route and (not pair_only or record.get('pairId')):
                runs.append(record)
                break
    return sorted(runs,key=lambda r:r['started'],reverse=True)


def record(data, node, source, message, **facts):
    if data.get('pairId'):
        Path('/var/log/aws-pipeline/scanned-release-active').touch()
    data['node'] = node
    data['events'].append(dict(time=now(),node=node,source=source,message=message,**facts))
    save(data)


def docker(*args, env=None, stdin=None, timeout=120):
    result = subprocess.run(['docker',*args],input=stdin,text=True,env=env,timeout=timeout,
                            stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    if result.returncode:
        raise RuntimeError(result.stdout[-850:].strip())
    return result.stdout.strip()


def build(data, folder, image, base):
    live = docker('inspect','secure-encryption-app','--format','{{.Image}}')
    docker('tag',live,base)
    record(data,'source','Application','Using running S3 Encryptor image',image=live)
    # Only distribution metadata is copied. No vulnerable package code or installer is present.
    (folder/'METADATA').write_text('Metadata-Version: 2.1\nName: PyYAML\nVersion: 5.3\nSummary: Academic scanner fixture\n')
    (folder/'Dockerfile').write_text('FROM '+base+'\nCOPY METADATA /opt/academic-fixture/PyYAML-5.3.dist-info/METADATA\n')
    record(data,'build','Docker','Building the application image with inert PyYAML 5.3 distribution metadata')
    docker('build','--network','none','--pull=false','-t',image,str(folder))
    data['imageID']=docker('image','inspect',image,'--format','{{.Id}}')
    record(data,'build','Docker','Image built',image=data['imageID'])


def harbor_api(path, extra=None):
    password=(HARBOR/'secrets/admin-password').read_text().strip()
    headers={'Authorization':'Basic '+base64.b64encode(('admin:'+password).encode()).decode()}
    headers.update(extra or {})
    req=urllib.request.Request('https://'+HOST+'/api/v2.0'+path, headers=headers)
    ctx=ssl.create_default_context(cafile=str(HARBOR/'cert/ca.crt'))
    with urllib.request.urlopen(req,context=ctx,timeout=15) as r:
        return json.load(r)


def harbor(data, folder, image):
    tag='test-'+data['id']
    ref=HOST+'/staging/'+REPO+':'+tag
    auth=folder/'auth'
    auth.mkdir(mode=0o700)
    env=dict(os.environ,DOCKER_CONFIG=str(auth))
    robot=json.loads((HARBOR/'secrets/ci-robot.json').read_text())
    docker('login',HOST,'--username',robot['name'],'--password-stdin',env=env,stdin=robot['secret']+'\n')
    docker('tag',image,ref)
    try:
        record(data,'harbor','Docker','Pushing to isolated Harbor repository',repository=ref)
        out=docker('push',ref,env=env)
        digest=re.search(r'digest: (sha256:[0-9a-f]{64})',out)
        if not digest: raise RuntimeError('Docker push returned no manifest digest')
        digest=digest.group(1)
        data.update(digest=digest,tag=tag)
        record(data,'harbor','Registry push','Harbor accepted the image',digest=digest)
        path='/projects/staging/repositories/'+REPO+'/artifacts/'+digest
        previous=None
        for _ in range(150):
            artifact=harbor_api(path+'?with_scan_overview=true')
            if artifact.get('digest')!=digest: raise RuntimeError('Artifact digest differs from push')
            scans=list((artifact.get('scan_overview') or {}).values())
            report=scans[0] if len(scans)==1 else {}
            status=report.get('scan_status','Pending')
            if status!=previous:
                record(data,'harbor','Harbor / Trivy','Artifact scan: '+status,digest=digest)
                previous=status
            if status=='Success':break
            if status in ('Error','Failed','Stopped'):raise RuntimeError('Trivy scan '+status)
            time.sleep(3)
        else:raise RuntimeError('Timed out waiting for Harbor scan')
        findings=harbor_api(path+'/additions/vulnerabilities',{'X-Accept-Vulnerabilities':MIME})
        payload=findings[MIME]
        if not isinstance(payload.get('vulnerabilities'),list):raise RuntimeError('Invalid vulnerability report')
        data['reportId']=report['report_id']
        data['scanner']=report['scanner']
        (ROOT/(data['id']+'.scan.json')).write_text(json.dumps(findings))
        data['counts']=report['summary']['summary']
        data['findings']=[{k:v.get(k) for k in ('id','package','version','severity')} for v in payload['vulnerabilities'] if str(v.get('package','')).lower()==('jinja2' if data.get('pairId') else 'pyyaml')]
        record(data,'harbor','Trivy report','Completed scan',counts=data['counts'],fixtureFindings=len(data['findings']))
        check=runpy.run_path(str(HARBOR/'tools/gate.py'))['check_report']
        try:check(report)
        except RuntimeError as exc:
            if not str(exc).startswith('Blocked:'):raise
            record(data,'harbor','Security gate',str(exc))
            try:docker('pull',ref,env=env)
            except RuntimeError as err:
                detail=str(err)
                data['pull']=detail
                record(data,'harbor','Harbor pull',detail)
            else:data['pull']='Pull permitted'
            data['state']='BLOCKED'
        else:
            data['state']='ACCEPTED'
            record(data,'harbor','Security gate','Existing policy permitted the scanned image')
        logs=[]
        for file in ['registry.log','proxy.log']:
            src=Path('/var/log/harbor')/file
            if not src.exists():continue
            with src.open('rb') as f:
                f.seek(max(0,src.stat().st_size-1048576))
                for line in f.read().decode(errors='replace').splitlines():
                    if REPO not in line or tag not in line:continue
                    match=re.search(r'(PUT|GET|HEAD) (/v2/[^ "\\]+) HTTP/[0-9.]+" (\d{3})',line)
                    if match: logs.append(dict(file=str(src),method=match[1],path=match[2],status=match[3],timestamp=line[:15]))
        data['registryLogs']=logs[-12:]
        if logs:record(data,'harbor','Harbor access log','Matched registry requests for this run',requests=len(logs))
    finally:
        subprocess.run(['docker','image','rm',ref],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)


def ecr(data, folder, image):
    import boto3
    keys=json.loads(Path('/opt/harbor-push-trigger/aws-credentials.json').read_text())
    session=boto3.Session(aws_access_key_id=keys['access_key'],aws_secret_access_key=keys['secret_key'],region_name='ap-south-1')
    client=session.client('ecr')
    # The existing collector confirms the active AWS Free plan before issuing this permit.
    allowance=json.loads(Path('/var/log/aws-pipeline/allowance.json').read_text())
    if allowance['until']<=time.time():
        raise RuntimeError('Current Free plan allowance unavailable')
    token=client.get_authorization_token()['authorizationData'][0]
    host=urllib.parse.urlsplit(token['proxyEndpoint']).hostname or ''
    if not re.fullmatch(r'[0-9]{12}\.dkr\.ecr\.ap-south-1\.amazonaws\.com',host):
        raise RuntimeError('Unexpected ECR registry endpoint')
    repo=host+'/'+REPO
    tag='test-'+data['id']
    ref=repo+':'+tag
    auth=folder/'ecr-auth'
    auth.mkdir(mode=0o700)
    env=dict(os.environ,DOCKER_CONFIG=str(auth))
    username,password=base64.b64decode(token['authorizationToken']).decode().split(':',1)
    docker('login',host,'--username',username,'--password-stdin',stdin=password+'\n',env=env)
    docker('tag',image,ref)
    data.update(tag=tag,transport='docker push',repository=repo)
    record(data,'ecr','ECR client','docker push '+ref)
    try:
        result=docker('push',ref,env=env)
    except RuntimeError as exc:
        detail=str(exc).strip()
        denied=any(x in detail.lower() for x in ('denied','not authorized','forbidden','403'))
        data['state']='ACCESS DENIED' if denied else 'PUSH FAILED'
        record(data,'ecr','ECR registry',detail)
    else:
        match=re.search(r'digest: (sha256:[0-9a-f]{64})',result)
        if not match:raise RuntimeError('No manifest digest returned by Docker')
        digest=match.group(1)
        data['digest']=digest
        record(data,'ecr','ECR registry','Docker push accepted',digest=digest)
        info=client.describe_images(repositoryName=REPO,imageIds=[{'imageTag':tag}])
        if info['imageDetails'][0]['imageDigest']!=digest:raise RuntimeError('ECR digest verification failed')
        data['state']='ACCEPTED'
        record(data,'ecr','AWS ECR API','ECR digest verified',digest=digest,requestId=info['ResponseMetadata']['RequestId'])
    finally:
        subprocess.run(['docker','image','rm',ref],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    data['cveVerdict']='No ECR vulnerability verdict observed'


def execute(run_id):
    data=json.loads((ROOT/(run_id+'.json')).read_text())
    image='academic-s3-registry:'+run_id
    base='academic-s3-base:'+run_id
    try:
        if data['route']=='scanned':
            import scanned_release
            scanned_release.execute(data)
            return
        with tempfile.TemporaryDirectory() as directory:
            folder=Path(directory)
            if data.get('pairId'):
                import comparison
                comparison.prepare(data,image)
            else:
                build(data,folder,image,base)
            {'harbor':harbor,'ecr':ecr}[data['route']](data,folder,image)
            if data.get('pairId') and data['route']=='ecr':comparison.verify_ec2(data)
    except Exception as exc:
        data['state']='ERROR'
        record(data,data.get('node','source'),'Diagnostic',str(exc)[:900])
    finally:
        for ref in (image,base):
            subprocess.run(['docker','image','rm',ref],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        data['finished']=now()
        save(data)


if __name__=='__main__':
    execute(uuid.UUID(sys.argv[1]).hex)

