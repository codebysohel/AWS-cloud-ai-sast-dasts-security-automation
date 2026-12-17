import json,os,sys
if sys.argv[1:3] not in (['logs','describe-log-streams'],['logs','filter-log-events']):
    raise SystemExit('Use logs describe-log-streams or logs filter-log-events')
key=json.load(open('/opt/harbor-push-trigger/aws-credentials.json'))
os.environ.update(AWS_ACCESS_KEY_ID=key['access_key'],AWS_SECRET_ACCESS_KEY=key['secret_key'],AWS_DEFAULT_REGION='ap-south-1')
os.execv('/usr/bin/aws',['aws']+sys.argv[1:])
