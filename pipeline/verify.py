import base64,json,ssl,urllib.request
from pathlib import Path
root=Path('/opt/harbor-push-trigger')
harbor=Path('/opt/harbor-local')
events=json.loads((root/'state.json').read_text())['events']
good=[(k,v) for k,v in events.items() if 'trigger-test-' in k][-1]
bad=[(k,v) for k,v in events.items() if 'trigger-negative-' in k][-1]
secret=(harbor/'secrets/admin-password').read_text().strip()
auth='Basic '+base64.b64encode(('admin:'+secret).encode()).decode()
context=ssl.create_default_context(cafile=str(harbor/'cert/ca.crt'))
req=urllib.request.Request('https://192.168.81.132/api/v2.0/projects/release/repositories/secure-encryption/artifacts?page_size=100',headers={'Authorization':auth})
with urllib.request.urlopen(req,context=context) as response: artifacts=json.load(response)
release_digests={x['digest'] for x in artifacts}
with urllib.request.urlopen('http://127.0.0.1:8080/api/health') as response: health=json.load(response)
checks={'passing_push_promoted':good[1]['status']=='passed' and good[1]['digest'] in release_digests,
        'vulnerable_push_blocked':bad[1]['status']=='blocked' and 'High' in bad[1]['reason'],
        'vulnerable_digest_absent_from_release':bad[0].split('|')[0] not in release_digests,
        'existing_app_healthy':health=={'status':'ok'},
        'positive_tag':good[0].split('|')[1],'negative_tag':bad[0].split('|')[1],
        'positive_digest':good[1]['digest'],'negative_digest':bad[0].split('|')[0]}
(root/'verification.json').write_text(json.dumps(checks,indent=2)+'\n')
print(json.dumps(checks,indent=2))
if not all(checks[k] for k in ('passing_push_promoted','vulnerable_push_blocked','vulnerable_digest_absent_from_release','existing_app_healthy')):raise SystemExit(1)
