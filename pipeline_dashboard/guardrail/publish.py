"""Deliver each committed local audit event to the dedicated provisioned DynamoDB table."""
import json
import sqlite3
import time
from datetime import datetime
from pathlib import Path
import boto3
from botocore.exceptions import ClientError
from auditor import DB

def publish():
    fresh=json.loads(Path('/var/log/aws-pipeline/allowance.json').read_text())
    if fresh['until']<=time.time():raise RuntimeError('Free plan verification expired')
    settings=json.loads(Path('/etc/secure-encryption-guardrail.json').read_text())
    key=json.loads(Path('/opt/harbor-push-trigger/aws-credentials.json').read_text())
    base=boto3.Session(aws_access_key_id=key['access_key'],aws_secret_access_key=key['secret_key'],region_name=settings['region'])
    creds=base.client('sts').assume_role(RoleArn=settings['role'],RoleSessionName='UbuntuAuditArchive')['Credentials']
    session=boto3.Session(aws_access_key_id=creds['AccessKeyId'],aws_secret_access_key=creds['SecretAccessKey'],aws_session_token=creds['SessionToken'],region_name=settings['region'])
    table=session.resource('dynamodb').Table(settings['table'])
    if table.table_status!='ACTIVE' or table.provisioned_throughput['WriteCapacityUnits']!=1 or table.provisioned_throughput['ReadCapacityUnits']!=1:
        raise RuntimeError('Unexpected audit table capacity')
    if table.table_size_bytes>100*1024*1024:raise RuntimeError('Local archive limit reached')
    with sqlite3.connect(str(DB),timeout=10) as db:
        db.execute('CREATE TABLE IF NOT EXISTS delivered(id TEXT PRIMARY KEY)')
        rows=db.execute('SELECT e.id,e.data FROM events e LEFT JOIN delivered d ON e.id=d.id WHERE d.id IS NULL ORDER BY e.rowid LIMIT 100').fetchall()
        for ident,raw in rows:
            event=json.loads(raw)
            event.update(recordKey=event['timestamp']+'#'+ident,ttl=int(datetime.fromisoformat(event['timestamp']).timestamp())+365*86400)
            try:table.put_item(Item=event,ConditionExpression='attribute_not_exists(recordKey)')
            except ClientError as exc:
                if exc.response['Error']['Code']!='ConditionalCheckFailedException':raise
            with db:db.execute('INSERT OR IGNORE INTO delivered VALUES(?)',(ident,))
        print('DynamoDB acknowledged',len(rows),'events;',db.execute('SELECT count(*) FROM delivered').fetchone()[0],'archived')

if __name__=='__main__':publish()
