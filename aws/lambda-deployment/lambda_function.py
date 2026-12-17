import io,json,re,time,zipfile
from pathlib import Path
import boto3
from botocore.exceptions import ClientError

REGION='ap-south-1'
INSTANCE='i-00562cb01116ad1eb'
REPOSITORY='secure-encryption-app'
PIPELINE=boto3.client('codepipeline',region_name=REGION)
SSM=boto3.client('ssm',region_name=REGION)
ECR=boto3.client('ecr',region_name=REGION)

def handler(event,context):
    job=event['CodePipeline.job']
    job_id=job['id']
    marker={}
    service='CodePipeline'
    def observed(state,action,**details):
        # Only log release metadata. Job input and credentials stay out of CloudWatch.
        if marker and time.time() < marker['until']:
            print(json.dumps(dict(schema='secure-encryption.release.v1',run=marker['run'],tag=marker['tag'],
                digest=digest,job=job_id,service=service,state=state,action=action,**details)),flush=True)
    try:
        data=job['data']
        source=data['inputArtifacts'][0]['location']['s3Location']
        credentials=data['artifactCredentials']
        s3=boto3.client('s3',region_name=REGION,
          aws_access_key_id=credentials['accessKeyId'],
          aws_secret_access_key=credentials['secretAccessKey'],
          aws_session_token=credentials['sessionToken'])
        raw=s3.get_object(Bucket=source['bucketName'],Key=source['objectKey'])['Body'].read()
        with zipfile.ZipFile(io.BytesIO(raw)) as artifact:
            digest=artifact.read('approved-digest.txt').decode().strip()
            if 'monitor.json' in artifact.namelist():
                try:
                    m=json.loads(artifact.read('monitor.json'))
                    if (isinstance(m,dict) and re.fullmatch(r'[0-9a-f]{64}',str(m.get('run','')))
                            and re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}',str(m.get('tag','')))
                            and isinstance(m.get('until'),(float,int)) and time.time()<m['until']<=time.time()+1800):
                        marker=m
                except (ValueError,UnicodeError):
                    pass
        if not re.fullmatch(r'sha256:[0-9a-f]{64}',digest):
            raise ValueError('Invalid approved digest')
        observed('Running','Deployment action received')
        service='ECR'
        image=ECR.describe_images(repositoryName=REPOSITORY,imageIds=[{'imageDigest':digest}])['imageDetails'][0]
        if image['imageDigest']!=digest:
            raise ValueError('ECR digest mismatch')
        observed('Verified','Deployment digest matched ECR',repository=REPOSITORY)
        service='EC2'
        script=Path(__file__).with_name('ec2-deploy.sh').read_text().replace('__APPROVED_DIGEST__',digest)
        command=SSM.send_command(InstanceIds=[INSTANCE],DocumentName='AWS-RunShellScript',
                                 Parameters={'commands':[script],'executionTimeout':['600']},
                                 TimeoutSeconds=600)['Command']['CommandId']
        observed('Running','SSM command accepted',instance=INSTANCE,command=command)
        deadline=time.monotonic()+660
        while time.monotonic()<deadline:
            try:
                response=SSM.get_command_invocation(CommandId=command,InstanceId=INSTANCE)
                status=response['Status']
                if status=='Success':
                    print('Verified deployment:',digest,'SSM command:',command)
                    observed('Succeeded','Container digest and health check verified',instance=INSTANCE,command=command)
                    service='CodePipeline'
                    PIPELINE.put_job_success_result(jobId=job_id)
                    return {'status':'success','digest':digest,'command':command}
                if status in ('Failed','Cancelled','TimedOut','Cancelling'):
                    print('SSM status:',status,'output:',response.get('StandardErrorContent','')[-2000:])
                    raise RuntimeError('SSM deployment '+status)
            except SSM.exceptions.InvocationDoesNotExist:
                pass
            time.sleep(5)
        raise RuntimeError('SSM command timed out')
    except Exception as error:
        observed('Failed','Deployment step failed',error=type(error).__name__)
        print('Deployment failed:',type(error).__name__,str(error))
        PIPELINE.put_job_failure_result(jobId=job_id,failureDetails={'type':'JobFailed','message':str(error)[:500]})
        raise
