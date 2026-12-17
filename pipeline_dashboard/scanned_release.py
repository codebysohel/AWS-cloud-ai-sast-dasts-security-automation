"""Scan a frozen copy of the maintained application locally and deploy the verified digest."""
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from datetime import datetime, timezone

import boto3
from botocore.config import Config
import registry_trial as trial

APP=Path('/home/hck/secure-encryption/app')
PROJECT=Path('/home/hck/Secure-Encryption-DevSecOps')
ROOT=Path('/opt/harbor-push-trigger')
DB=Path('/opt/harbor-local/data/trivy-adapter/trivy/db')
sys.path.insert(0,str(ROOT))
from release_log import ticket


def execute(data, verify_only=False):
    cfg=json.loads((PROJECT/'delivery/aws/cloud-config.json').read_text())
    cw=json.loads(Path('/etc/aws-pipeline-monitor.json').read_text())
    keys=json.loads((ROOT/'aws-credentials.json').read_text())
    sess=boto3.Session(aws_access_key_id=keys['access_key'],aws_secret_access_key=keys['secret_key'],region_name=cfg['region'])
    ecr=sess.client('ecr')
    cloud=sess.client('logs',config=Config(connect_timeout=4,read_timeout=6,retries={'max_attempts':1}))
    pipeline=sess.client('codepipeline')
    run=data['id']; tag='scanned-'+run
    allowance=ticket(run,tag)
    if not allowance:raise RuntimeError('Current Free Tier publishing allowance unavailable')
    reports=trial.ROOT/(run+'.reports')
    reports.mkdir(mode=0o700,exist_ok=verify_only)
    data.update(tag=tag,cloudRun=allowance['run'])
    data.setdefault('checks',[])
    local='s3-encryptor-verified:'+run
    registry=cfg['account']+'.dkr.ecr.'+cfg['region']+'.amazonaws.com'
    remote=registry+'/'+cfg['repo']+':'+tag

    def publish(stage,rule,status,detail):
        Path('/var/log/aws-pipeline/scanned-release-active').touch()
        detail=str(detail)[:550]
        observation=dict(rule=rule,status=status,detail=detail,time=trial.now())
        data['checks']=[x for x in data['checks'] if x['rule']!=rule]+[observation]
        trial.record(data,stage,rule,detail,status=status)
        try:
            if time.time()>=allowance['until']:raise RuntimeError('Free Tier allowance expired')
            msg=dict(schema='secure-encryption.rules.v1',run=run,route='SCANNED',digest=data.get('digest'),observedAt=observation['time'],**observation)
            response=cloud.put_log_events(logGroupName=cw['group'],logStreamName=cw['stream'],logEvents=[dict(timestamp=int(time.time()*1000),message=json.dumps(msg))])
            if response.get('rejectedLogEventsInfo'):raise RuntimeError('CloudWatch rejected event')
            data['published']=data.get('published',0)+1
        except Exception as exc:
            data['telemetryError']=type(exc).__name__
        trial.save(data)

    def check(stage,rule,fn):
        publish(stage,rule,'RUNNING','Check started')
        try: detail=fn()
        except Exception as exc:
            publish(stage,rule,'FAILED',str(exc));raise
        publish(stage,rule,'PASSED',detail)

    def verify():
        for _ in range(150):
            try:
                state=pipeline.get_pipeline_execution(pipelineName=cfg['pipeline'],pipelineExecutionId=data['execution'])['pipelineExecution']['status']
            except pipeline.exceptions.PipelineExecutionNotFoundException:
                # A fresh execution ID can precede visibility in the read API.
                time.sleep(5)
                continue
            if state=='Succeeded':return 'CodePipeline succeeded after EC2 digest and /api/health validation'
            if state not in ('InProgress','Stopping'):raise RuntimeError('CodePipeline '+state+' · '+data['execution'])
            time.sleep(5)
        raise RuntimeError('Timed out awaiting deployment')

    if verify_only:
        if not data.get('execution') or not data.get('digest'):
            raise ValueError('No submitted deployment to verify')
        check('ec2','EC2 deployment',verify)
        data.update(state='SUCCEEDED',finished=trial.now())
        trial.save(data)
        return

    def command(name,args):
        path=reports/(name+'.log')
        with path.open('w') as out:
            r=subprocess.run(['docker']+args,stdout=out,stderr=subprocess.STDOUT,timeout=320)
        if r.returncode:raise RuntimeError(name+' failed (exit '+str(r.returncode)+'); see '+str(path))
        return name+' exited 0'

    with tempfile.TemporaryDirectory() as work:
        w=Path(work); src=w/'src';src.mkdir(mode=0o755)
        files=['app.py','aws_ops.py','wsgi.py','index.html','styles.css','app.js','requirements.lock']
        try:
            for f in APP.iterdir():
                if f.is_file():shutil.copyfile(str(f),str(src/f.name))
            srcarg=str(src)+':/workspace:ro'
            check('source','Gitleaks',lambda:command('gitleaks',['run','--rm','--network','none','-v',srcarg,'ghcr.io/gitleaks/gitleaks:v8.30.1','dir','/workspace','--redact','--no-banner']))
            check('source','Bandit',lambda:command('bandit',['run','--rm','--network','none','-v',srcarg,'secure-encryption-tools:local','bandit','-l','app.py','aws_ops.py','wsgi.py']))
            check('source','pip-audit',lambda:command('pip-audit',['run','--rm','-v',srcarg,'secure-encryption-tools:local','pip-audit','--strict','-r','requirements.lock']))
            check('build','Docker build',lambda:command('build',['build','-t',local,str(src)]))
            image=trial.docker('inspect','--type','image',local,'--format','{{.Id}}')
            data['imageID']=image
            def integrity():
                if trial.docker('image','inspect',image,'--format','{{.Config.User}}')!='10001:10001':raise RuntimeError('Unexpected container user')
                cid=trial.docker('create','--network','none',image)
                try:
                    for f in files:
                        target=w/('verify-'+f)
                        trial.docker('cp',cid+':/app/'+f,str(target))
                        if target.read_bytes()!=(src/f).read_bytes():raise RuntimeError('Source mismatch: '+f)
                finally:trial.docker('rm',cid)
                return 'Seven maintained files matched the snapshot; user 10001:10001'
            check('build','Image integrity',integrity)
            check('build','Application tests',lambda:command('tests',['run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,noexec,size=64m','-e','PYTHONPATH=/app','-v',str(src/'tests.py')+':/test.py:ro','--entrypoint','python',image,'/test.py']))
            def scan():
                metadata=json.loads((DB/'metadata.json').read_text())
                until=datetime.fromisoformat(metadata['NextUpdate'].split('.')[0]+'+00:00')
                if until<=datetime.now(timezone.utc):raise RuntimeError('Local vulnerability database is stale')
                archive=w/'image.tar';trial.docker('save','-o',str(archive),image);archive.chmod(0o644)
                scanner=trial.docker('inspect','trivy-adapter','--format','{{.Image}}')
                raw=trial.docker('run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                    '--tmpfs','/tmp:rw,nosuid,nodev,size=512m','-v',str(DB)+':/cache/db:ro','-v',str(archive)+':/input.tar:ro',
                    '--entrypoint','/usr/local/bin/trivy',scanner,'image','--input','/input.tar','--cache-dir','/cache','--cache-backend','memory',
                    '--skip-db-update','--skip-java-db-update','--skip-check-update','--offline-scan','--scanners','vuln','--format','json','--quiet',timeout=300)
                report=json.loads(raw);(reports/'trivy.json').write_text(raw)
                if report.get('Metadata',{}).get('ImageID')!=image:raise RuntimeError('Trivy image identity mismatch')
                results=report.get('Results') or []
                if not {'os-pkgs','lang-pkgs'}<=set(r.get('Class') for r in results):raise RuntimeError('Incomplete OS/Python inventory')
                counts={}
                for section in results:
                    for v in section.get('Vulnerabilities',[]):
                        sev=v['Severity'];counts[sev]=counts.get(sev,0)+1
                data['counts']=counts
                if set(counts)-{'LOW','MEDIUM','NEGLIGIBLE'}:raise RuntimeError('Image rejected: '+json.dumps(counts))
                return 'OS and application dependencies scanned; High 0, Critical 0 · '+metadata['UpdatedAt']
            check('build','Local Trivy gate',scan)

            def push():
                token=ecr.get_authorization_token()['authorizationData'][0]
                if token['proxyEndpoint']!='https://'+registry:raise RuntimeError('Unexpected ECR endpoint')
                user,secret=base64.b64decode(token['authorizationToken']).decode().split(':',1)
                auth=w/'auth';auth.mkdir(mode=0o700);env=dict(os.environ,DOCKER_CONFIG=str(auth))
                trial.docker('login',registry,'--username',user,'--password-stdin',stdin=secret+'\n',env=env)
                trial.docker('tag',image,remote)
                output=trial.docker('push',remote,env=env,timeout=300)
                (reports/'push.log').write_text(output)
                digest=re.search(r'digest: (sha256:[0-9a-f]{64})',output).group(1)
                fetched=ecr.batch_get_image(repositoryName=cfg['repo'],imageIds=[dict(imageTag=tag)])['images'][0]
                if fetched['imageId']['imageDigest']!=digest or json.loads(fetched['imageManifest'])['config']['digest']!=image:
                    raise RuntimeError('ECR manifest differs from scanned image')
                data['digest']=digest
                return remote+'@'+digest
            check('ecr','ECR digest',push)
            marker=dict(allowance,tag=tag)
            def deploy():
                bundle=io.BytesIO()
                with zipfile.ZipFile(bundle,'w',zipfile.ZIP_DEFLATED) as z:
                    z.writestr('approved-digest.txt',data['digest']+'\n');z.writestr('monitor.json',json.dumps(marker))
                version=sess.client('s3').put_object(Bucket=cfg['bucket'],Key='approved/approved.zip',Body=bundle.getvalue())['VersionId']
                execution=pipeline.start_pipeline_execution(name=cfg['pipeline'],clientRequestToken=run,sourceRevisions=[dict(actionName='ApprovedArtifact',revisionType='S3_OBJECT_VERSION_ID',revisionValue=version)])['pipelineExecutionId']
                data['execution']=execution
                return execution
            check('delivery','CodePipeline trigger',deploy)
            check('ec2','EC2 deployment',verify)
            data['state']='SUCCEEDED'
        finally:
            for ref in (remote,local):
                subprocess.run(['docker','image','rm',ref],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

