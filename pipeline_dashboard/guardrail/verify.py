"""Verify actual archived events and staged EventBridge patterns using the audit role."""
import json,sqlite3
from pathlib import Path
import boto3
cfg=json.loads(Path('/etc/secure-encryption-guardrail.json').read_text())
key=json.loads(Path('/opt/harbor-push-trigger/aws-credentials.json').read_text())
c=boto3.client('sts',aws_access_key_id=key['access_key'],aws_secret_access_key=key['secret_key']).assume_role(RoleArn=cfg['role'],RoleSessionName='GuardrailVerification')['Credentials']
s=boto3.Session(aws_access_key_id=c['AccessKeyId'],aws_secret_access_key=c['SecretAccessKey'],aws_session_token=c['SessionToken'],region_name=cfg['region'])
db=sqlite3.connect('/var/lib/secure-encryption-guardrail/audit.sqlite3')
for pillar in ['IDENTITY','DATA']:
 e=json.loads(db.execute('select data from events where pillar=? limit 1',(pillar,)).fetchone()[0])
 r=s.resource('dynamodb').Table(cfg['table']).get_item(Key={'accountId':cfg['account'],'recordKey':e['timestamp']+'#'+e['id']},ConsistentRead=True)
 print('DynamoDB',pillar,'verified',r.get('Item',{}).get('eventName'))
for region,kind,name in [('us-east-1','identity','CreateRole'),('ap-south-1','data','PutBucketEncryption')]:
 events=s.client('cloudtrail',region_name=region).lookup_events(LookupAttributes=[dict(AttributeKey='EventName',AttributeValue=name)],MaxResults=1)['Events']
 if not events: print(region,'No matching history');continue
 raw=json.loads(events[0]['CloudTrailEvent'])
 env=dict(version='0',id=events[0]['EventId'],source='aws.'+raw['eventSource'].split('.')[0],account=cfg['account'],time=events[0]['EventTime'].strftime('%Y-%m-%dT%H:%M:%SZ'),region=region,resources=[],detail=raw)
 env['detail-type']='AWS API Call via CloudTrail'
 pat=Path('/usr/local/lib/secure-encryption-guardrail/'+kind+'-pattern.json').read_text()
 print('Pattern test',region,name,s.client('events',region_name=region).test_event_pattern(EventPattern=pat,Event=json.dumps(env))['Result'])
t=s.client('dynamodb').describe_table(TableName=cfg['table'])['Table']
print('Table',t['TableName'],t['TableStatus'],'RCU',t['ProvisionedThroughput']['ReadCapacityUnits'],'WCU',t['ProvisionedThroughput']['WriteCapacityUnits'])

