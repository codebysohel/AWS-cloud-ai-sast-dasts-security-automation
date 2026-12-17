"""Fixed SSM document payload. Only the pre-reviewed marker image can execute."""
import base64, json, os, re, subprocess, tempfile, time
run='{{ Run }}'
digest='{{ Digest }}'
assert re.fullmatch('[a-f0-9]{32}',run) and re.fullmatch('sha256:[a-f0-9]{64}',digest)
host='778655339612.dkr.ecr.ap-south-1.amazonaws.com'
repo='s3-encryptor-scan-lab'
image=host+'/'+repo+'@'+digest
expected='sha256:337d34162d49229532e94940ccdb3732d0bee84db1bc29af2641ef11a6b90f94'
region='ap-south-1'
def aws(*args):
    return subprocess.check_output(['aws','--region',region,*args],text=True,timeout=25).strip()
state='FAILED'
detail='EC2 verification failed'
try:
    found=aws('ecr','describe-images','--repository-name',repo,'--image-ids','imageTag=test-'+run,'--query','imageDetails[0].imageDigest','--output','text')
    if found!=digest:raise ValueError('Run tag and requested digest differ')
    with tempfile.TemporaryDirectory() as auth:
        env=dict(os.environ,DOCKER_CONFIG=auth)
        subprocess.run(['docker','login',host,'--username','AWS','--password-stdin'],input=aws('ecr','get-login-password')+'\n',text=True,env=env,check=True,stdout=subprocess.DEVNULL)
        subprocess.run(['docker','pull',image],env=env,check=True,timeout=80,stdout=subprocess.DEVNULL)
    manifest=json.loads(aws('ecr','batch-get-image','--repository-name',repo,'--image-ids','imageDigest='+digest,
                            '--query','images[0].imageManifest','--output','text'))
    if manifest['config']['digest']!=expected:raise ValueError('Unexpected registry configuration digest')
    info=json.loads(subprocess.check_output(['docker','image','inspect',image],text=True))[0]
    if image not in info.get('RepoDigests',[]):raise ValueError('Docker did not retain the requested immutable digest')
    marker=subprocess.check_output(['docker','run','--rm','--name','academic-proof-'+run,'--network','none','--read-only',
        '--cap-drop','ALL','--security-opt','no-new-privileges','--user','65534:65534','--memory','32m','--pids-limit','8',
        '--no-healthcheck','--entrypoint','/academic-proof',image],text=True,timeout=20).strip()
    if marker!='ACADEMIC_DEPENDENCY_ROLLBACK_OBSERVED':raise ValueError('Marker mismatch')
    state='PASSED';detail=marker
except Exception as exc:
    detail=str(exc)[:220]
event=dict(schema='secure-encryption.rules.v1',run=run,route='ECR',rule='EC2 isolated marker',status=state,detail=detail,digest=digest)
aws('logs','put-log-events','--log-group-name','/aws/lambda/secure-encryption-deploy','--log-stream-name','harbor-release',
    '--log-events',json.dumps([dict(timestamp=int(time.time()*1000),message=json.dumps(event))]))
print(state,detail)
if state!='PASSED':raise SystemExit(1)

