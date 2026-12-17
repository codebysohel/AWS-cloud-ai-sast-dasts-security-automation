"""Classify and route both pillars locally using the reference notifier's card vocabulary."""
import json
import sys
from common.notifier import _build_adaptive_card

def route(e):
    action=e['eventName']
    if e.get('risk'):
        level='PRIVILEGE'
    elif e['status'] in ('FAILED','REVIEW','UNBOUNDED','UNKNOWN'):
        level='REVIEW'
    elif action in ('DeleteUserPermissionsBoundary','DeleteRolePermissionsBoundary','CreatePolicyVersion','SetDefaultPolicyVersion'):
        level='PRIVILEGE REVIEW'
    else:level='INFO'
    e.update(level=level,actionTaken=action)
    card=_build_adaptive_card(pillar=e['pillar'],account_id=e['accountId'],resource_name=e['resourceName'],
        resource_type=e['resourceType'],principal=e['principal'],event_name=action,region=e['region'],action_taken=action,status=e['status'])
    e['notice']=card['attachments'][0]['content']['body'][0]['text']
    return e

def prepare(b):
    for p in b['principals']:
        admin='AdministratorAccess' in p['attached'] or any(n.endswith('/AdministratorAccess') for n in p['inherited'])
        p['risk']=bool(admin or p['allowed'])
        p['adminPolicy']=admin
    b['events']=[route(e) for e in b['events']]
    for row in b.get('buckets',[]):
        if row['time']!=b.get('bucketScan'):continue
        e=dict(id='verify:'+row['name']+':'+row['time'],timestamp=row['time'],pillar='DATA',resourceName=row['name'],resourceType='S3_BUCKET',
            principal='Ubuntu audit role',eventName='EncryptorVerifyBucket',region=row['region'],status=row['status'],source='Encryptor verification',
            accountId=b['account'],details={'algorithm':row['algorithm'],'checks':row.get('verify',{})},app=True)
        b['events'].append(route(e))
    return b

if __name__=='__main__':
    if sys.argv[1:]==['--verification-container']:
        from app_events import parse
        from pathlib import Path
        account=json.loads(Path('/etc/secure-encryption-guardrail.json').read_text())['account']
        print(json.dumps([route(e) for e in parse(sys.stdin,account,'Isolated Ubuntu verification')]))
    else:
        print(json.dumps(prepare(json.load(sys.stdin))))
