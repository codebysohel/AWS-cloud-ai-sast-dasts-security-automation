"""Collect read-only evidence. Writes one complete JSON batch to stdout."""
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import boto3
from botocore.config import Config
from botocore.exceptions import ClientError
from edge import inventory as edge_inventory
from app_events import collect as app_events
from bucket_audit import inspect as inspect_bucket
from common.identity import extract_principal
from data_guardrail.aws_ops import hardened_bucket_policy

HERE = Path(__file__).resolve().parent
DB = Path('/var/lib/secure-encryption-guardrail/audit.sqlite3')
SENSITIVE = ['iam:PutUserPolicy','iam:AttachUserPolicy','iam:CreatePolicyVersion','iam:PassRole']
POLICY_EVENTS = {'PutBucketPolicy','DeleteBucketPolicy'}
def stamp():
    return datetime.now(timezone.utc).isoformat()

def identity(iam):
    """Read each principal and summarize direct and inherited policies. Simulate selected user privileges."""
    users,roles,groups=[],[],{}
    for p in iam.get_paginator('get_account_authorization_details').paginate(Filter=['User','Role','Group']):
        users.extend(p.get('UserDetailList',[]));roles.extend(p.get('RoleDetailList',[]))
        groups.update({g['GroupName']:g for g in p.get('GroupDetailList',[])})
    result=[]
    for kind,items in [('User',users),('Role',roles)]:
        for item in items:
            name=item[kind+'Name']
            attached=[p['PolicyName'] for p in item.get('AttachedManagedPolicies',[])]
            inline=[p['PolicyName'] for p in item.get(kind+'PolicyList',[])]
            inherited=[]
            for gn in item.get('GroupList',[]):
                g=groups[gn]
                inherited.extend(gn+'/'+p['PolicyName'] for p in g.get('AttachedManagedPolicies',[])+g.get('GroupPolicyList',[]))
            linked=item['Path'].startswith('/aws-service-role/')
            boundary=item.get('PermissionsBoundary',{}).get('PermissionsBoundaryArn')
            row=dict(name=name,type=kind,boundary=boundary or '',boundaryStatus='SERVICE-LINKED' if linked else
                     ('ATTACHED / UNVALIDATED' if boundary else 'UNBOUNDED'),attached=attached,inline=inline,
                     inherited=inherited,mfa=None,activeKeys=None,console=None,allowed=[],simulation='Not assessed')
            if kind=='User':
                row['mfa']=sum(len(p['MFADevices']) for p in iam.get_paginator('list_mfa_devices').paginate(UserName=name))
                row['activeKeys']=sum(k['Status']=='Active' for p in iam.get_paginator('list_access_keys').paginate(UserName=name) for k in p['AccessKeyMetadata'])
                try: iam.get_login_profile(UserName=name);row['console']=True
                except iam.exceptions.NoSuchEntityException:row['console']=False
                try:
                    tests=iam.simulate_principal_policy(PolicySourceArn=item['Arn'],ActionNames=SENSITIVE)
                    row['allowed']=[v['EvalActionName'] for v in tests['EvaluationResults'] if v['EvalDecision']=='allowed']
                    row['simulation']='Conditional' if any(v.get('MissingContextValues') for v in tests['EvaluationResults']) else 'Evaluated'
                except ClientError as e:row['simulation']=e.response['Error']['Code']
            result.append(row)
    return result

def trail_record(e,region):
    raw=json.loads(e['CloudTrailEvent']);name=e['EventName'];source=raw.get('eventSource','')
    pillar={'iam.amazonaws.com':'IDENTITY','s3.amazonaws.com':'DATA','kms.amazonaws.com':'DATA'}.get(source)
    if not pillar:return None
    args=raw.get('requestParameters') or {}
    if not isinstance(args,dict):return None
    kind='S3_BUCKET' if source.startswith('s3.') else ('KMS_KEY' if source.startswith('kms.') else 'IAM_PRINCIPAL')
    key=next((str(args[k]) for k in ('bucketName','userName','roleName','groupName','policyArn','aliasName','keyId') if args.get(k)),None)
    key=key or next((r['ResourceName'] for r in e.get('Resources',[]) if r.get('ResourceName')),None)
    if not key and source.startswith('kms.'):return None
    if source.startswith('kms.') and name not in ('CreateKey','CreateAlias','DisableKey','ScheduleKeyDeletion','EnableKeyRotation'):return None
    attrs={}
    if source.startswith('s3.'):
        if name=='PutBucketEncryption':
            cfg=args.get('ServerSideEncryptionConfiguration',{}); rule=cfg.get('Rule',{}) if isinstance(cfg,dict) else {}
            if isinstance(rule,list):rule=next(iter(rule),{})
            default=rule.get('ApplyServerSideEncryptionByDefault',{})
            attrs={'algorithm':default.get('SSEAlgorithm','Unreported'),'bucketKey':rule.get('BucketKeyEnabled'),'kmsKey':default.get('KMSMasterKeyID','')}
        elif name in ('PutBucketPublicAccessBlock','PutPublicAccessBlock'):
            cfg=args.get('PublicAccessBlockConfiguration') or args.get('publicAccessBlockConfiguration') or {}
            attrs={k:cfg.get(k) for k in ('BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets')}
        elif name=='PutBucketVersioning':
            attrs={'versioning':(args.get('VersioningConfiguration') or {}).get('Status','Unreported')}
        elif name=='PutBucketPolicy':
            pol=args.get('bucketPolicy',args.get('BucketPolicy',args.get('policy',{})))
            if isinstance(pol,str):
                try:pol=json.loads(pol)
                except ValueError:pol={}
            stmts=pol.get('Statement',[]) if isinstance(pol,dict) else []
            attrs={'referenceDenies':'Exact matches' if all(st in stmts for st in hardened_bucket_policy(key)['Statement']) else 'Unverified'}
    return dict(id=e['EventId'],timestamp=e['EventTime'].isoformat(),accountId=raw.get('recipientAccountId'),
        region=region,pillar=pillar,resourceType=kind,resourceName=key or 'Account',principal=extract_principal(raw.get('userIdentity')),
        eventName=name,source='CloudTrail history',status='FAILED' if raw.get('errorCode') else 'OBSERVED',
        details=attrs,app='SecureS3Encryptor/1' in str(raw.get('userAgent','')))

def collect():
    permit=json.loads(Path('/var/log/aws-pipeline/allowance.json').read_text())
    if permit['until']<=time.time():raise RuntimeError('Existing Free plan check has expired')
    cfg=json.loads(Path('/etc/secure-encryption-guardrail.json').read_text())
    key=json.loads(Path('/opt/harbor-push-trigger/aws-credentials.json').read_text())
    base=boto3.Session(aws_access_key_id=key['access_key'],aws_secret_access_key=key['secret_key'],region_name=cfg['region'])
    sts=base.client('sts').assume_role(RoleArn=cfg['role'],RoleSessionName='UbuntuGuardrailAudit')['Credentials']
    s=boto3.Session(aws_access_key_id=sts['AccessKeyId'],aws_secret_access_key=sts['SecretAccessKey'],aws_session_token=sts['SessionToken'],region_name=cfg['region'])
    now=datetime.now(timezone.utc);since=now-timedelta(days=90)
    prior={}
    if DB.exists():
        with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True) as db:
            row=db.execute("select data from snapshot where id=1").fetchone()
            if row:
                prior=json.loads(row[0]); since=max(since,datetime.fromisoformat(prior['time'])-timedelta(minutes=30))
    principals=identity(s.client('iam'));events=[];routes=[]
    for region in sorted(set(['us-east-1',cfg['region']])):
        ct=s.client('cloudtrail',region_name=region)
        bus=s.client('events',region_name=region)
        rules=[{'name':r['Name'],'state':r['State']} for page in bus.get_paginator('list_rules').paginate(EventBusName='default',NamePrefix='SecureEncryption') for r in page['Rules']]
        routes.append(dict(region=region,bus=bus.describe_event_bus(Name='default')['Arn'],rules=rules,trails=len(ct.describe_trails()['trailList'])))
        for page in ct.get_paginator('lookup_events').paginate(StartTime=since,EndTime=now,LookupAttributes=[{'AttributeKey':'ReadOnly','AttributeValue':'false'}]):
            for raw in page['Events']:
                parsed=trail_record(raw,region)
                if parsed:events.append(parsed)
            time.sleep(.52)
    edges=edge_inventory(s)
    buckets=prior.get('buckets',[])
    scanned=prior.get('bucketScan')
    if not scanned or now-datetime.fromisoformat(scanned)>=timedelta(hours=12):
        buckets=[inspect_bucket(s,b,cfg['account']) for b in cfg['buckets']]
        scanned=now.isoformat()
        for b in buckets:b['time']=scanned
    local,appStatus=app_events(since,cfg['account']);events.extend(local)
    print(json.dumps(dict(appStatus=appStatus,buckets=buckets,bucketScan=scanned,time=now.isoformat(),principals=principals,events=events,routes=routes,edges=edges,account=cfg['account'])))

if __name__=='__main__':collect()
