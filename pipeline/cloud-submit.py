#!/usr/bin/env python3
"""Publish a gate-approved Harbor release digest to ECR and start CodePipeline."""
import base64,hashlib,io,json,os,re,subprocess,sys,tempfile,zipfile
from pathlib import Path
import boto3
from botocore.exceptions import ClientError
from release_log import ticket, emit

ROOT=Path('/opt/harbor-push-trigger')
BASE=Path('/opt/harbor-local')
REGION='ap-south-1'
REPOSITORY='secure-encryption-app'
ECR='778655339612.dkr.ecr.ap-south-1.amazonaws.com/secure-encryption-app'
BUCKET='secure-encryption-artifacts-778655339612-ap-south-1'
PIPELINE='secure-encryption-deploy'
digest,staging_tag=sys.argv[1:3]
if not re.fullmatch(r'sha256:[a-f0-9]{64}',digest):raise SystemExit('Invalid digest')
record_path=ROOT/('cloud-'+hashlib.sha256((digest+'|'+staging_tag).encode()).hexdigest()+'.json')
record=json.loads(record_path.read_text()) if record_path.exists() else {'digest':digest,'staging_tag':staging_tag}
def save():
 tmp=record_path.with_suffix('.tmp');tmp.write_text(json.dumps(record,indent=2)+'\n');tmp.replace(record_path)
key=json.loads((ROOT/'aws-credentials.json').read_text())
session=boto3.Session(aws_access_key_id=key['access_key'],aws_secret_access_key=key['secret_key'],region_name=REGION)
ecr=session.client('ecr');s3=session.client('s3');pipeline=session.client('codepipeline')
tag='approved-'+digest[7:23]
marker=ticket(digest,staging_tag)
uploaded=False
if not record.get('ecr_verified'):
 try:
  detail=ecr.describe_images(repositoryName=REPOSITORY,imageIds=[{'imageTag':tag}])['imageDetails'][0]
  if detail['imageDigest']!=digest:raise RuntimeError('Existing immutable ECR tag has a different digest')
 except ecr.exceptions.ImageNotFoundException:
  robot=json.loads((BASE/'secrets/ci-robot.json').read_text())
  with tempfile.TemporaryDirectory(prefix='harbor-cloud-auth-') as tmp:
   env=dict(os.environ,DOCKER_CONFIG=tmp)
   subprocess.run(['docker','login','192.168.81.132','-u',robot['name'],'--password-stdin'],input=robot['secret']+'\n',env=env,text=True,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   release='192.168.81.132/release/secure-encryption@'+digest
   subprocess.run(['docker','pull',release],env=env,check=True,stdout=subprocess.DEVNULL)
   token=base64.b64decode(ecr.get_authorization_token()['authorizationData'][0]['authorizationToken']).decode().split(':',1)[1]
   subprocess.run(['docker','login','--username','AWS','--password-stdin',ECR.split('/')[0]],input=token,env=env,text=True,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
   subprocess.run(['docker','tag',release,ECR+':'+tag],env=env,check=True)
   subprocess.run(['docker','push',ECR+':'+tag],env=env,check=True,stdout=subprocess.DEVNULL)
  uploaded=True
  detail=ecr.describe_images(repositoryName=REPOSITORY,imageIds=[{'imageTag':tag}])['imageDetails'][0]
  if detail['imageDigest']!=digest:raise RuntimeError('ECR digest mismatch; deployment blocked')
 record.update(ecr_verified=True,ecr_image=ECR+'@'+digest,ecr_tag=tag);save()
 emit(session,marker,record,'ECR','Verified','Pushed and verified image' if uploaded else 'Verified existing approved image',repository=REPOSITORY)
if not record.get('source_version'):
 artifact=io.BytesIO()
 with zipfile.ZipFile(artifact,'w',zipfile.ZIP_DEFLATED) as bundle:
  bundle.writestr('approved-digest.txt',digest+'\n')
  if marker:bundle.writestr('monitor.json',json.dumps(marker))
 result=s3.put_object(Bucket=BUCKET,Key='approved/approved.zip',Body=artifact.getvalue(),ContentType='application/zip')
 if not result.get('VersionId'):raise RuntimeError('S3 source bucket versioning is required')
 record['source_version']=result['VersionId'];save()
if not record.get('execution_id'):
 token=hashlib.sha256((digest+'|'+staging_tag).encode()).hexdigest()
 response=pipeline.start_pipeline_execution(name=PIPELINE,clientRequestToken=token,
  sourceRevisions=[{'actionName':'ApprovedArtifact','revisionType':'S3_OBJECT_VERSION_ID','revisionValue':record['source_version']}])
 record['execution_id']=response['pipelineExecutionId'];save()
 emit(session,marker,record,'CodePipeline','Running','Execution started',execution=record['execution_id'],pipeline=PIPELINE)
try:
 result=pipeline.get_pipeline_execution(pipelineName=PIPELINE,pipelineExecutionId=record['execution_id'])
 previous=record.get('pipeline_status')
 record['pipeline_status']=result['pipelineExecution']['status']
 if record['pipeline_status']!=previous and record['pipeline_status'] in ('Succeeded','Failed','Stopped','Superseded','Cancelled'):
  emit(session,marker,record,'CodePipeline',record['pipeline_status'],'Execution '+record['pipeline_status'].lower(),execution=record['execution_id'],pipeline=PIPELINE)
except pipeline.exceptions.PipelineExecutionNotFoundException:
 record['pipeline_status']='Starting'
save()
print(json.dumps(record))
