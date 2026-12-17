"""Produce one redacted scanner report using random, unissued test text and the installed Gitleaks image."""
import hashlib
import json
import secrets
import subprocess
import tempfile
import uuid
from pathlib import Path
from registry_trial import ROOT,now

with tempfile.TemporaryDirectory() as work:
    source=Path(work)/'example.txt'
    source.write_text('example_token=ghp_'+secrets.token_hex(18)+'\n')
    source.chmod(0o644)
    result=subprocess.run(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL',
        '-v',str(source)+':/fixtures/example.txt:ro','ghcr.io/gitleaks/gitleaks:v8.30.1',
        'dir','/fixtures','--no-banner','--redact','--report-format','json','--report-path','-'],
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=45)
    if result.returncode!=1:raise SystemExit('Expected a Gitleaks finding, exit '+str(result.returncode))
    rules=[dict(rule=x['RuleID'],status='TRIGGERED',detail='Unissued test value detected in example.txt, line '+str(x['StartLine'])) for x in json.loads(result.stdout)]
    if not rules:raise SystemExit('No rule ID returned')
    ident=uuid.uuid4().hex
    data=dict(id=ident,kind='Gitleaks fixture',tag='local-rule-test',digest=None,state='DETECTED',complete=True,
              rules=rules,findings=[],started=now())
    dest=ROOT/(ident+'.demo.json')
    temp=dest.with_suffix('.tmp');temp.write_text(json.dumps(data));temp.replace(dest)
    print(ident,[r['rule'] for r in rules])

