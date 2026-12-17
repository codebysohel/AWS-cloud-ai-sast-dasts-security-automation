"""Small local dashboard for the existing Harbor push-trigger pipeline."""
import asyncio
import hashlib
import json
import os
import pathlib
import re
import tempfile
import time
import uuid

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse, FileResponse
import sqlite3
import attack_lab
import registry_trial
registry_busy = set()

APP = FastAPI()
HERE = pathlib.Path(__file__).resolve().parent
SOURCE = pathlib.Path('/home/hck/secure-encryption/app')
SCRIPTS = HERE / 'stages'
DEMO = os.environ.get('DASHBOARD_RED_DEMO') == '1'
if DEMO:
    SOURCE = pathlib.Path('/home/hck/Secure-Encryption-DevSecOps/testing-pipeline/app')
if os.environ.get('DASHBOARD_SOURCE'):
    SOURCE = pathlib.Path(os.environ['DASHBOARD_SOURCE'])
FILES = ['01-build.sh','02-push.sh','03-gate.py','04-ecr.py','05-codepipeline.py']
timing = {}
IMAGE = '192.168.81.132/staging/secure-encryption'
PORT = os.environ.get('DASHBOARD_PORT', '8080')
TIMEOUT = int(os.environ.get('DASHBOARD_TIMEOUT', '2400'))
statuses = {str(i): 'IDLE' for i in range(1, 6)}
messages = []
busy = False
current = {'tag': '', 'dry': True, 'built': False, 'pushed': False, 'source_hash': ''}
THEMES = {'blue': '#2563eb', 'purple': '#7c3aed', 'black': '#202124', 'red': '#c92e45'}


def log(message):
    """Store a plain message for the browser; never include robot or AWS credentials."""
    messages.append(str(message))


@APP.middleware('http')
async def local_only(request, call_next):
    """Protect this root-run local tool against other hosts and cross-site form posts."""
    host = request.headers.get('host', '')
    if host not in (f'127.0.0.1:{PORT}', f'localhost:{PORT}'):
        return HTMLResponse('Invalid local host', status_code=403)
    if request.method == 'POST':
        origin = request.headers.get('origin', '')
        if origin not in (f'http://127.0.0.1:{PORT}', f'http://localhost:{PORT}') or request.headers.get('x-dashboard-request') != '1':
            return HTMLResponse('Local dashboard request required', status_code=403)
    return await call_next(request)


@APP.get('/', response_class=HTMLResponse)
async def home():
    """Serve the adjacent index.html so no separate web server is necessary."""
    return (HERE / 'index.html').read_text(encoding='utf-8')


@APP.get('/ui/{asset}')
def dashboard_asset(asset: str):
    if asset not in ('monitor.css', 'monitor.js', 'guardrail.css', 'guardrail.js', 'lab.css', 'lab.js', 'security.html', 'topology.css', 'topology.js', 'registry-ui.js', 'rules.js'):
        raise HTTPException(404, 'Unknown dashboard asset')
    return FileResponse(HERE / asset, headers={'Cache-Control': 'no-cache'})


@APP.get('/rule-set-triggered')
def rule_dashboard():
    return FileResponse(HERE / 'rules.html')


@APP.get('/api/rule-evidence')
def rule_evidence(run: str = ''):
    from rule_evidence import view
    if run and not re.fullmatch(r'(?:[a-f0-9]{32}|w?[a-f0-9]{64})', run):
        raise HTTPException(400, 'Invalid run')
    return view(run)


@APP.get('/api/topology-feed')
def topology_feed():
    from topology_feed import snapshot
    return snapshot()


@APP.get('/api/guardrail')
def guardrail():
    """Read the last committed two-pillar audit without AWS credentials in the browser."""
    from guardrail.auditor import snapshot
    try:
        return snapshot()
    except (sqlite3.Error, OSError, TypeError, ValueError):
        raise HTTPException(503, 'Awaiting a complete guardrail audit')


@APP.get('/api/audit')
def audit_feed(pillar: str = '', limit: int = 50):
    if pillar not in ('', 'IDENTITY', 'DATA') or not 1 <= limit <= 200:
        raise HTTPException(400, 'Invalid pillar or limit')
    from guardrail.auditor import recent
    return {'success':True,'events':recent(pillar,limit)}


@APP.get('/api/audit/summary')
def audit_summary():
    report=guardrail()
    return {'success':True,'byPillar':report['counts'],'time':report['time']}


@APP.get('/api/log-analytics')
def log_analytics(minutes: int = 60, run: str = '', cursor: int = -1, service: str = '',
                  level: str = '', action: str = '', bucket: int = -1, runtime: bool = False, flowRun: str = ''):
    from analytics import LEVELS, SCOPES, SERVICES, read
    if minutes not in SCOPES or (service and service not in SERVICES) or (level and level not in LEVELS):
        raise HTTPException(400, 'Invalid analytics filter')
    if any(v and not re.fullmatch('[a-f0-9]{64}',v) for v in (run,flowRun)) or len(action)>200 or not (-1<=bucket<2**62) or not (-1<=cursor<2**63):
        raise HTTPException(400, 'Invalid release, bucket, cursor or action')
    try:
        return read(minutes,run,cursor,service,level,action,bucket,runtime,flowRun)
    except sqlite3.Error:
        raise HTTPException(503,'Local log archive unavailable')


@APP.get('/api/cloudwatch')
def cloudwatch_events(run: str = ''):
    """Read local evidence only. Browser refreshes never make AWS requests."""
    from cloud_view import snapshot
    if run and not re.fullmatch('[a-f0-9]{64}',run):
        raise HTTPException(400,'Invalid release identifier')
    return snapshot(run)


@APP.get('/api/status')
async def status():
    """Return current dashboard state without disclosing secrets or Harbor credentials."""
    return dashboard_state()


def dashboard_state():
    """Describe the current run and the selected color in the application's stylesheet."""
    css = (SOURCE / 'styles.css').read_text(encoding='utf-8')
    match = re.search(r'--brand\s*:\s*(#[0-9a-fA-F]{6})', css)
    value = match.group(1).lower() if match else ''
    theme = next((name for name, color in THEMES.items() if color == value), 'custom')
    return {'stages': statuses, 'busy': busy, 'tag': current['tag'], 'dry': current['dry'],
            'timing': timing, 'demo': DEMO, 'theme': theme, 'built': current['built'],
            'pushed': current['pushed']}


@APP.get('/api/logs/stream')
async def stream():
    """Stream live command output and stage status to the browser using SSE."""
    async def events():
        index = 0
        while True:
            while index < len(messages):
                yield 'data: ' + json.dumps({'message': messages[index]}) + '\n\n'
                index += 1
            yield 'event: status\ndata: ' + json.dumps(dashboard_state()) + '\n\n'
            await asyncio.sleep(1)
    return StreamingResponse(events(), media_type='text/event-stream', headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


async def command(args, env=None, stdin=None):
    """Run an existing Docker tool and relay its stdout and stderr as each line arrives."""
    safe_args = ['<robot-user>' if args[:2] == ['docker', 'login'] and i > 0 and args[i-1] == '-u' else x for i, x in enumerate(args)]
    log('$ ' + ' '.join(safe_args))
    process = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT, stdin=asyncio.subprocess.PIPE if stdin else asyncio.subprocess.DEVNULL, env=env)
    if stdin:
        process.stdin.write(stdin.encode()); await process.stdin.drain(); process.stdin.close()
    while True:
        line = await process.stdout.readline()
        if not line: break
        log(line.decode('utf-8', errors='replace').rstrip())
    if await process.wait() != 0:
        raise RuntimeError('Command failed: ' + args[0])


def source_hash():
    """Identify the application files used for the image so a stale build is not pushed."""
    files = ['Dockerfile', '.dockerignore', 'requirements.lock', 'tests.py', 'app.py',
             'aws_ops.py', 'wsgi.py', 'index.html', 'styles.css', 'app.js']
    digest = hashlib.sha256()
    for name in files:
        digest.update(name.encode('utf-8') + b'\0')
        digest.update((SOURCE / name).read_bytes())
    return digest.hexdigest()


async def stage(number, dry):
    """Run one stage using the maintained source and the existing Harbor automation."""
    if dry:
        if not (SOURCE / 'Dockerfile').is_file(): raise RuntimeError('Existing application Dockerfile was not found')
        descriptions = ['validate source scans and Docker build', 'simulate push to Harbor staging',
            'simulate a scan and a successful gate', 'simulate approved ECR publication', 'simulate CodePipeline status']
        log('DRY RUN: would ' + descriptions[number - 1] + '; no image or cloud changes made.')
        await asyncio.sleep(.5); return
    if os.geteuid() != 0: raise RuntimeError('Live mode requires the launcher and sudo for Docker and watcher state')
    if number == 1:
        current.update(tag='dashboard-' + time.strftime('%Y%m%dt%H%M%Sz', time.gmtime()) + '-' + uuid.uuid4().hex[:6], built=False, pushed=False, source_hash='')
    elif number == 2 and not current['built']:
        raise RuntimeError('Build the image in stage 1 first')
    elif number >= 3 and not current['pushed']:
        raise RuntimeError('Push the image in stage 2 first')
    script = str(SCRIPTS / FILES[number-1])
    if number <= 2:
        if number == 2 and source_hash() != current['source_hash']:
            raise RuntimeError('Application source changed after the build. Run stage 1 again before pushing.')
        before = source_hash() if number == 1 and not DEMO else ''
        await command(['bash', script, str(SOURCE), IMAGE + ':' + current['tag'], 'demo' if DEMO else 'normal'])
        if number == 1:
            after = source_hash()
            if before and before != after:
                raise RuntimeError('Application source changed during the build. Build it again before pushing.')
            current['source_hash'] = after
        current['built' if number == 1 else 'pushed'] = True
    else:
        await command(['/usr/bin/python3', '-u', script, current['tag']])



async def perform(numbers, dry):
    """Run requested stages sequentially and stop the dashboard on the first failure."""
    global busy
    try:
        for number in numbers:
            timing[str(number)] = [time.time(), None]
            statuses[str(number)] = 'RUNNING'; log(f'--- Stage {number} started ---')
            try:
                await stage(number, dry)
                statuses[str(number)] = 'PASSED'; log(f'--- Stage {number} passed ---')
            except Exception as error:
                statuses[str(number)] = 'FAILED'; log(f'--- Stage {number} failed: {error} ---'); break
            finally:
                timing[str(number)][1] = time.time()
    finally:
        busy = False


async def start(request, numbers):
    """Start one dashboard job at a time and validate the requested simulation mode."""
    global busy
    try: body = await request.json()
    except Exception: raise HTTPException(400, 'Expected JSON with dry_run boolean')
    if busy or attack_lab.running or registry_busy: raise HTTPException(409, 'Another dashboard or lab job is running')
    dry = body.get('dry_run')
    if not isinstance(dry, bool): raise HTTPException(400, 'dry_run must be true or false')
    if current['dry'] != dry:
        current.update(tag='', built=False, pushed=False, source_hash='', dry=dry)
        for key in statuses: statuses[key] = 'IDLE'
    if numbers == [1, 2, 3, 4, 5] or numbers == [1]:
        for key in statuses: statuses[key] = 'IDLE'
    if numbers[0] == 1:
        timing.clear()
    busy = True; asyncio.create_task(perform(numbers, dry))
    return {'started': numbers, 'dry_run': dry}


@APP.get('/security-monitoring')
async def security_monitoring():
    """Serve a separate forensic view backed by the same authentic local lab events."""
    return FileResponse(HERE / 'security.html')


@APP.get('/api/registry-trials')
def registry_trials():
    return {'runs': registry_trial.latest(), 'busy': bool(registry_busy), 'comparison':registry_trial.latest(pair_only=True), 'activeRoutes':sorted(registry_busy), 'quarantine':attack_lab.running, 'pipeline':busy}


async def registry_worker(data):
    global registry_busy
    try:
        proc = await asyncio.create_subprocess_exec('/opt/harbor-push-trigger/aws-venv/bin/python',
            str(HERE/'registry_trial.py'), data['id'])
        if await proc.wait():
            raise RuntimeError('Registry worker terminated')
    except Exception as exc:
        data = json.loads((registry_trial.ROOT/(data['id']+'.json')).read_text())
        data['state']='ERROR'
        data['finished']=registry_trial.now()
        registry_trial.record(data,data.get('node','source'),'Worker',str(exc))
    finally:
        registry_busy.discard(data['route'])


@APP.post('/api/registry-trials/{route}')
async def start_registry_trial(route: str):
    global registry_busy
    if route=='compare':
        if busy or registry_busy:raise HTTPException(409,'A registry route is already active')
        pair=uuid.uuid4().hex
        branches=[registry_trial.begin(r) for r in ('harbor','ecr')]
        for branch in branches:
            branch['pairId']=pair
            registry_trial.save(branch)
            registry_busy.add(branch['route'])
            asyncio.create_task(registry_worker(branch))
        return {'id':branches[0]['id'],'route':'harbor','pairId':pair,'branches':{b['route']:b['id'] for b in branches}}
    if route not in registry_trial.ROUTES:
        raise HTTPException(404, 'Unknown trial')
    if busy or route in registry_busy or 'scanned' in registry_busy or (route=='scanned' and (attack_lab.running or registry_busy)):
        raise HTTPException(409,'This route or a production job is active')
    data = registry_trial.begin(route)
    registry_busy.add(route)
    asyncio.create_task(registry_worker(data))
    return {'id':data['id'],'route':route}


@APP.get('/api/attack-lab/inventory')
def attack_inventory():
    """Inspect the verified application imports and installed container packages without AWS calls."""
    from library_inventory import inventory
    try:
        return inventory()
    except (OSError, ValueError, RuntimeError) as exc:
        raise HTTPException(503, 'Application inventory unavailable') from exc


@APP.get('/api/attack-lab/context')
def lab_operational_context():
    """Expose sanitized prior pipeline evidence with explicit separate attribution."""
    from library_inventory import operational_context
    try:
        return operational_context()
    except (OSError, ValueError, sqlite3.Error):
        raise HTTPException(503, 'Operational context unavailable')


@APP.get('/api/attack-lab')
async def attack_lab_state():
    """Show authentic local research evidence from attack_lab.py separately from CloudWatch."""
    return attack_lab.snapshot()


@APP.post('/api/attack-lab/run')
async def run_attack_lab(request: Request):
    """Run the single allowlisted harmless fixture. Existing local-origin checks apply."""
    try:
        body = await request.json()
    except ValueError:
        raise HTTPException(400, 'Expected a scenario object')
    if not isinstance(body, dict) or body != {'scenario': attack_lab.SCENARIO}:
        raise HTTPException(400, 'Only the academic dependency-tampering scenario is supported')
    if busy or attack_lab.running or 'scanned' in registry_busy:
        raise HTTPException(409, 'A quarantine or production job is already running')
    attack_lab.running = True
    asyncio.create_task(attack_lab.execute())
    return {'started': True, 'scenario': attack_lab.SCENARIO, 'academic': True}


@APP.post('/api/stage/{number}')
async def start_stage(number: int, request: Request):
    """Start a single named stage; later stages observe the approved image's real run."""
    if number not in range(1, 6): raise HTTPException(404, 'Stage must be 1 through 5')
    return await start(request, [number])


@APP.post('/api/run-all')
async def run_all(request: Request):
    """Run the five stages in order, stopping on any failed check."""
    return await start(request, [1, 2, 3, 4, 5])


@APP.post('/api/docker-trigger')
async def docker_trigger(request: Request):
    """Build and push the selected source, then follow the existing security and AWS stages."""
    return await start(request, [1, 2, 3, 4, 5])


@APP.post('/api/theme')
async def change_theme(request: Request):
    """Update only the application's CSS theme variables before the next image build."""
    if busy or attack_lab.running or registry_busy:
        raise HTTPException(409, 'Wait for the current pipeline or lab run to finish')
    try:
        data = await request.json()
        name = data.get('theme')
    except (ValueError, AttributeError):
        raise HTTPException(400, 'Expected a theme name')
    if not isinstance(name, str) or name not in THEMES:
        raise HTTPException(400, 'Choose blue, purple, black or red')

    path = SOURCE / 'styles.css'
    before = path.read_text(encoding='utf-8')
    root = re.search(r':root\s*\{([^}]*)\}', before, re.DOTALL)
    if not root:
        raise HTTPException(422, 'The application theme variables were not found')
    variables = {'brand': THEMES[name]}
    updated = root.group(0)
    for key, value in variables.items():
        updated, count = re.subn(r'(--' + key + r'\s*:\s*)#[0-9a-fA-F]{6}',
                                 lambda match: match.group(1) + value, updated)
        if count != 1:
            raise HTTPException(422, 'Unexpected application theme variable: ' + key)
    after = before[:root.start()] + updated + before[root.end():]
    # Keep the hint and key-result text readable when the black theme uses light panels.
    after = after.replace('color:#ae959c', 'color:var(--muted)')
    after = after.replace('color:#dfcdd2', 'color:var(--text)')
    if after != before:
        stat = path.stat()
        with tempfile.NamedTemporaryFile('w', dir=path.parent, encoding='utf-8', delete=False) as temp:
            temp.write(after)
            temp_path = pathlib.Path(temp.name)
        try:
            os.chmod(temp_path, stat.st_mode & 0o777)
            if os.geteuid() == 0:
                os.chown(temp_path, stat.st_uid, stat.st_gid)
            os.replace(temp_path, path)
        finally:
            temp_path.unlink(missing_ok=True)
        current.update(tag='', built=False, pushed=False, source_hash='')
        timing.clear()
        for key in statuses:
            statuses[key] = 'IDLE'
    log('Application theme set to ' + name + ' in ' + str(path))
    return {'theme': name, 'changed': after != before, 'path': str(path)}


if __name__ == '__main__':
    import uvicorn
    uvicorn.run(APP, host='127.0.0.1', port=int(PORT), log_level='warning')
