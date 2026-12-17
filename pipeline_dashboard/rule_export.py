"""Send allowlisted rule evidence to the already configured CloudWatch stream under its existing budget."""
import fcntl
import json
import os
import sys
import time
from pathlib import Path
import boto3
from botocore.config import Config
from rule_evidence import catalog,evidence,RECEIPTS

sys.path.insert(0,'/opt/harbor-push-trigger')
from release_log import ticket


def main():
    os.umask(0o077)
    RECEIPTS.mkdir(exist_ok=True,mode=0o700)
    settings=json.loads(Path('/etc/aws-pipeline-monitor.json').read_text())
    keys=json.loads(Path('/opt/harbor-push-trigger/aws-credentials.json').read_text())
    logs=boto3.client('logs',aws_access_key_id=keys['access_key'],aws_secret_access_key=keys['secret_key'],
        region_name=settings['region'],config=Config(connect_timeout=4,read_timeout=7,retries={'max_attempts':0}))
    with (RECEIPTS/'lock').open('w') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        for entry,path in catalog():
            dst=RECEIPTS/(entry['id']+'.json')
            if dst.exists():continue
            d=evidence(entry,path)
            if not d['complete'] or d['kind']=='SCANNED':continue
            if not ticket(d['digest'] or entry['id'],d['tag'] or entry['id']):
                print('Waiting for current Free Tier allowance or monthly ticket capacity');continue
            records=[dict(rule=r['rule'],status=r['status'],detail=r['detail'][:320]) for r in d['rules']]
            records.extend(dict(rule=v['id'],status='MATCH',detail='{} {} · {}'.format(v['package'],v['version'],v['severity'])) for v in d['findings'])
            # Only structured evidence is exported. Preserve original observation time when backfilling.
            messages=[json.dumps(dict(schema='secure-encryption.rules.v1',run=d['id'],route=d['kind'],
                observedAt=entry['time'],digest=d['digest'],**row)) for row in records]
            if sum(len(m.encode())+26 for m in messages)>32768:
                print('Batch exceeds local volume cap:',entry['id']);continue
            stamp=int(time.time()*1000)
            response=logs.put_log_events(logGroupName=settings['group'],logStreamName=settings['stream'],
                logEvents=[dict(timestamp=stamp,message=m) for m in messages])
            if response.get('rejectedLogEventsInfo'):raise RuntimeError('CloudWatch rejected log events')
            receipt=dict(group=settings['group'],stream=settings['stream'],region=settings['region'],events=len(messages),
                         requestId=response['ResponseMetadata']['RequestId'],publishedAt=stamp)
            temp=dst.with_suffix('.tmp');temp.write_text(json.dumps(receipt));temp.replace(dst)
            print(entry['id'],receipt['events'],receipt['requestId'])


if __name__=='__main__':main()

