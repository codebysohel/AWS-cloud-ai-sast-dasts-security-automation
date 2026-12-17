"""Read existing distributions and included CloudFront metrics. Empty inventory makes no metric calls."""
from datetime import datetime,timedelta,timezone
from botocore.exceptions import ClientError

def inventory(s):
    api=s.client('cloudfront');now=datetime.now(timezone.utc);result=[]
    for page in api.get_paginator('list_distributions').paginate():
        for item in page['DistributionList'].get('Items',[]):
            row=dict(id=item['Id'],domain=item['DomainName'],enabled=item['Enabled'],sampled=now.isoformat())
            result.append(row)
            if len(result)>3:
                row['status']='Inventory only: monitoring cap';continue
            try:
                conf=api.get_distribution_config(Id=item['Id'])['DistributionConfig']
                row['standardLogsV1']=conf.get('Logging',{}).get('Enabled',False)
                cw=s.client('cloudwatch',region_name='us-east-1')
                for name,stat in [('Requests','Sum'),('TotalErrorRate','Average')]:
                    dp=cw.get_metric_statistics(Namespace='AWS/CloudFront',MetricName=name,Dimensions=[
                        {'Name':'DistributionId','Value':item['Id']},{'Name':'Region','Value':'Global'}],
                        StartTime=now-timedelta(minutes=15),EndTime=now,Period=900,Statistics=[stat])['Datapoints']
                    row[name]=max(dp,key=lambda d:d['Timestamp'])[stat] if dp else None
            except ClientError as exc:row['error']=exc.response['Error']['Code']
    return result
