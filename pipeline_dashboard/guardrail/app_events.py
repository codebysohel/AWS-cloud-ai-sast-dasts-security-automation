"""Read only the Encryptor's allowlisted JSON outcomes from the verified Ubuntu container."""
import json
import subprocess

def collect(since,account,container='secure-encryption-app',source='Ubuntu Encryptor'):
    proc=subprocess.run(['docker','logs','--since',since.isoformat(),container],stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,text=True,timeout=25,errors='replace')
    if proc.returncode:return [], 'Container unavailable'
    return parse(proc.stdout.splitlines(),account,source),'Listening for structured outcomes'

def parse(lines,account,source):
    events=[]
    for line in lines:
        try:e=json.loads(line)
        except ValueError:continue
        if not isinstance(e,dict) or e.get('schema')!='secure-s3.audit.v1' or e.get('operation') not in ('Apply','Verify','Upload'):continue
        events.append(dict(id='app:'+e['id'],timestamp=e['timestamp'],accountId=account,pillar='DATA',resourceType='S3_BUCKET',
                resourceName=e.get('bucket','Unreported'),principal='Encryptor request',eventName='Encryptor'+e['operation'],
                region='App runtime',source=source,status='SUCCESS' if e['success'] else 'FAILED',app=True,
                details={k:e[k] for k in ('steps','checks','http','verifiedSseKms') if k in e}))
    return events
