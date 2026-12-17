#!/usr/bin/env python3
"""Verify image source matches a snapshot, then test and scan that snapshot."""
import hashlib,json,os,re,shutil,subprocess,sys,tempfile
from pathlib import Path

digest,tag=sys.argv[1:3]
if not re.fullmatch(r'sha256:[a-f0-9]{64}',digest):raise SystemExit('invalid digest')
ROOT=Path('/opt/harbor-push-trigger')
SOURCE=Path('/home/hck/secure-encryption/app')
BASE=Path('/opt/harbor-local')
report_dir=ROOT/'source-reports'/hashlib.sha256((digest+'|'+tag).encode()).hexdigest()
report_dir.mkdir(parents=True,mode=0o700,exist_ok=True)
result_file=report_dir/'results.json'
if result_file.exists() and json.loads(result_file.read_text()).get('status')=='passed':
 print('Existing source checks passed');raise SystemExit(0)
files=['app.py','aws_ops.py','wsgi.py','app.js','index.html','styles.css','requirements.lock']
robot=json.loads((BASE/'secrets/ci-robot.json').read_text())
image='192.168.81.132/staging/secure-encryption@'+digest
result={'digest':digest,'tag':tag,'steps':{},'status':'running'}
def save():result_file.write_text(json.dumps(result,indent=2)+'\n')
def run(name,args,env=None,input_text=None):
 r=subprocess.run(args,env=env,input=input_text,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
 (report_dir/(name+'.log')).write_text(r.stdout)
 result['steps'][name]={'exit_code':r.returncode}
 save()
 if r.returncode:raise RuntimeError(name+' failed')
try:
 with tempfile.TemporaryDirectory(prefix='source-gate-') as temp:
  temporary=Path(temp);snapshot=temporary/'source';snapshot.mkdir()
  for name in files+['tests.py']:
   shutil.copyfile(SOURCE/name,snapshot/name)
   (snapshot/name).chmod(0o644)
  with tempfile.TemporaryDirectory(prefix='source-gate-auth-') as authdir:
   env=dict(os.environ,DOCKER_CONFIG=authdir)
   subprocess.run(['docker','login','192.168.81.132','-u',robot['name'],'--password-stdin'],input=robot['secret']+'\n',text=True,env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   subprocess.run(['docker','pull',image],env=env,check=True,stdout=subprocess.DEVNULL)
   metadata=json.loads(subprocess.check_output(['docker','image','inspect',image],env=env,text=True))[0]
   if metadata['Config'].get('User')!='10001:10001':raise RuntimeError('image must use the expected non-root user')
   container=subprocess.check_output(['docker','create','--network','none','--entrypoint','/bin/false',image],env=env,text=True).strip()
   try:
    for name in files:
     target=temporary/('image-'+name)
     subprocess.run(['docker','cp',container+':/app/'+name,str(target)],env=env,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
     if hashlib.sha256(target.read_bytes()).digest()!=hashlib.sha256((snapshot/name).read_bytes()).digest():
      raise RuntimeError('pushed image does not match maintained source: '+name)
   finally:
    subprocess.run(['docker','rm',container],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   run('01-tests',['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges','--tmpfs','/tmp:rw,nosuid,noexec,size=64m','-e','PYTHONPATH=/app','-v',str(snapshot/'tests.py')+':/test.py:ro','--entrypoint','python',image,'/test.py'],env)
   run('02-gitleaks',['docker','run','--rm','--network','none','-v',str(snapshot)+':/repo:ro','ghcr.io/gitleaks/gitleaks:v8.30.1','dir','/repo','--no-banner','--redact'],env)
   run('03-bandit',['docker','run','--rm','--network','none','-v',str(snapshot)+':/workspace:ro','secure-encryption-tools:local','bandit','-l','app.py','aws_ops.py','wsgi.py'],env)
   run('04-pip-audit',['docker','run','--rm','-v',str(snapshot)+':/workspace:ro','secure-encryption-tools:local','pip-audit','-r','requirements.lock','--strict'],env)
 result['status']='passed';save();print('Source snapshot matches image; all four checks passed')
except Exception as exc:
 result.update(status='failed',reason=str(exc));save();print('Source gate failed:',str(exc),file=sys.stderr);sys.exit(1)
