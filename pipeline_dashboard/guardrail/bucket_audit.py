"""Snapshot verified buckets twice daily using the existing Encryptor verification code."""
import json
from datetime import datetime, timezone
from botocore.exceptions import ClientError
from encryptor_checks import verify_bucket
from data_guardrail.aws_ops import get_bucket_region, hardened_bucket_policy

def canonical(st):
    result=dict(st)
    result.pop('Sid',None)
    for key in ('Resource','Action'):
        value=result.get(key,[])
        result[key]=sorted(value if isinstance(value,list) else [value])
    return result

def inspect(session,name,account):
    now=datetime.now(timezone.utc).isoformat()
    row=dict(name=name,time=now,algorithm='Unknown',bucketKey=None,kmsKey='',versioning='Unknown',
             tls='UNKNOWN',kmsPolicy='UNKNOWN',publicBlock={},status='UNKNOWN',region='Unknown')
    s3=session.client('s3')
    try:
        region=get_bucket_region(s3,name); row['region']=region
        # This is the same read-only function used by the application's /api/verify handler.
        app=verify_bucket(session,region,name)
        row['verify']={k:v['ok'] for k,v in app.items()}
        s3=session.client('s3',region_name=region)
        owner=dict(Bucket=name,ExpectedBucketOwner=account)
        rule=s3.get_bucket_encryption(**owner)['ServerSideEncryptionConfiguration']['Rules'][0]
        default=rule['ApplyServerSideEncryptionByDefault']
        row.update(algorithm=default['SSEAlgorithm'],kmsKey=default.get('KMSMasterKeyID',''),bucketKey=rule.get('BucketKeyEnabled',False))
        row['versioning']=s3.get_bucket_versioning(**owner).get('Status','Disabled')
        try:row['publicBlock']=s3.get_public_access_block(**owner)['PublicAccessBlockConfiguration']
        except ClientError as ex:
            if ex.response['Error']['Code']!='NoSuchPublicAccessBlockConfiguration':raise
            row['publicBlock']={k:False for k in ('BlockPublicAcls','IgnorePublicAcls','BlockPublicPolicy','RestrictPublicBuckets')}
        try:policy=json.loads(s3.get_bucket_policy(**owner)['Policy']).get('Statement',[])
        except ClientError as ex:
            if ex.response['Error']['Code']!='NoSuchBucketPolicy':raise
            policy=[]
        if isinstance(policy,dict):policy=[policy]
        observed=[canonical(st) for st in policy]
        for key,st in zip(('tls','kmsPolicy'),hardened_bucket_policy(name)['Statement']):
            row[key]='MATCH' if canonical(st) in observed else 'NO EXACT MATCH'
        row['status']='MATCH' if (row['algorithm']=='aws:kms' and bool(row['kmsKey']) and row['bucketKey'] and
                row['versioning']=='Enabled' and len(row['publicBlock'])==4 and all(row['publicBlock'].values())
                and row['tls']==row['kmsPolicy']=='MATCH') else 'REVIEW'
    except ClientError as ex:row['error']=ex.response['Error']['Code']
    return row
