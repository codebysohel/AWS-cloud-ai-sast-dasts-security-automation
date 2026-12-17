"""Compare two registry routes using one pre-reviewed marker image; production has its own route."""
import json
import time
from pathlib import Path
import boto3
import registry_trial as trial

PIN='sha256:337d34162d49229532e94940ccdb3732d0bee84db1bc29af2641ef11a6b90f94'
FIXTURE=Path('/var/lib/secure-encryption-comparison/fixture.tar')

def prepare(data,image):
    version=trial.docker('exec','secure-encryption-app','python','-c',
                         'from importlib.metadata import version;print(version("Jinja2"))')
    trial.record(data,'source','Inventory','S3 Encryptor uses Jinja2 '+version+'; fixture declares Jinja2 2.10 metadata only.')
    if not FIXTURE.is_file():raise RuntimeError('Prepared fixture archive missing')
    try:actual=trial.docker('image','inspect',PIN,'--format','{{.Id}}')
    except RuntimeError:
        trial.docker('load','-i',str(FIXTURE))
        actual=trial.docker('image','inspect',PIN,'--format','{{.Id}}')
    if actual!=PIN:raise RuntimeError('Unexpected fixture image')
    trial.docker('tag',PIN,image)
    data['imageID']=PIN
    trial.record(data,'build','Docker','Identical pinned image selected for both registries',image=PIN)

def verify_ec2(data):
    """Only the fixed marker SSM document is authorized on the existing EC2 instance."""
    if data['state']!='ACCEPTED':return
    keys=json.loads(Path('/opt/harbor-push-trigger/aws-credentials.json').read_text())
    sess=boto3.Session(aws_access_key_id=keys['access_key'],aws_secret_access_key=keys['secret_key'],region_name='ap-south-1')
    run=data['id'];digest=data['digest']
    data['ecrVerdict']='ACCEPTED'
    data['state']='RUNNING'
    trial.record(data,'ec2','EC2 verification','Requesting network-isolated marker execution')
    started=int(time.time()*1000)-5000
    cmd=sess.client('ssm').send_command(DocumentName='SecureEncryptionAcademicMarkerV1',DocumentVersion='2',
        InstanceIds=['i-00562cb01116ad1eb'],Parameters={'Run':[run],'Digest':[digest]},TimeoutSeconds=150)
    data['commandId']=cmd['Command']['CommandId']
    trial.record(data,'ec2','Systems Manager','Fixed marker command accepted',commandId=data['commandId'])
    logs=sess.client('logs')
    for _ in range(28):
        result=logs.filter_log_events(logGroupName='/aws/lambda/secure-encryption-deploy',logStreamNames=['harbor-release'],
            startTime=started,filterPattern='{ ($.run = "'+run+'") && ($.rule = "EC2 isolated marker") }')
        for event in result.get('events',[]):
            row=json.loads(event['message'])
            if row.get('digest')!=digest or row.get('schema')!='secure-encryption.rules.v1':continue
            data['ec2Receipt']=dict(row,eventId=event['eventId'])
            data['state']='SUCCEEDED' if row.get('status')=='PASSED' else 'ERROR'
            trial.record(data,'ec2','EC2 marker',row['detail'],status=row.get('status'))
            return
        time.sleep(6)
    raise RuntimeError('No matching EC2 execution receipt before deadline')

