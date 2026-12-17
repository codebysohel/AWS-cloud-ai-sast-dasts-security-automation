"""Read the installed Harbor watcher decisions for exactly one dashboard tag."""
import json
from pathlib import Path
import runpy
import time

def follow(stage, tag):
    """Return once the watcher proves the selected stage completed for this digest."""
    check = runpy.run_path('/opt/harbor-local/tools/gate.py')['check_report']
    previous = None
    previous_execution = None
    deadline = time.monotonic() + 2400
    while time.monotonic() < deadline:
        events = json.loads(Path('/opt/harbor-push-trigger/state.json').read_text())['events']
        matches = [(key.split('|')[0], e) for key, e in events.items() if key.endswith('|' + tag)]
        if len(matches) > 1:
            raise RuntimeError('Ambiguous staging tag')
        digest, event = matches[0] if matches else ('', {})
        cloud = event.get('cloud', {})
        status = (event.get('scan_status', 'Waiting'), event.get('status', 'Waiting'), cloud.get('pipeline_status', 'Waiting'))
        if status != previous:
            print('Scan: %s | Watcher: %s | AWS: %s' % status)
            previous = status
        if stage == 3 and event.get('source_checks') == 'passed' and event.get('release_report'):
            counts = check(event['report'])
            check(event['release_report'])
            print('Trivy counts: ' + json.dumps({k: counts.get(k, 0) for k in ('Critical','High','Medium','Low','Unknown')}))
            print('Approved digest: ' + digest)
            return
        if stage == 4 and cloud.get('ecr_verified') and cloud.get('digest') == digest:
            print('ECR verified: ' + cloud['ecr_image'])
            return
        if stage == 5 and cloud.get('execution_id'):
            if previous_execution != cloud['execution_id']:
                print('CodePipeline execution: ' + cloud['execution_id'])
                previous_execution = cloud['execution_id']
            if status[2] == 'Succeeded' and event.get('status') == 'passed':
                return
        if event.get('status') == 'blocked':
            raise RuntimeError(event.get('reason','Gate rejected image'))
        time.sleep(3)
    raise TimeoutError('Timed out waiting for the installed watcher')

