"""Single controlled S3 Encryptor dependency-tampering scenario with real forensic observations."""
import asyncio
import ast
import hashlib
import json
import os
import shutil
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from library_inventory import inventory, SOURCE, CONTAINER

ROOT = Path('/var/lib/secure-encryption-attack-lab')
SCENARIO = 'dependency-tampering'
STAGES = [('snapshot','Quarantined source'), ('tamper','boto3 library copy'),
          ('runtime','Isolated runtime analysis'), ('gate','Integrity security gate'),
          ('harbor','Harbor / Trivy'), ('ecr','AWS ECR'), ('delivery','CodePipeline / EC2')]
running = False
result = dict(state='IDLE', events=[], steps={}, academic=True)


def timestamp():
    """Timestamp actual local observations in UTC."""
    return datetime.now(timezone.utc).isoformat()


def save():
    """Atomically persist the latest snapshot and a per-run final report."""
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    raw = json.dumps(result, indent=2) + '\n'
    temporary = ROOT/'latest.tmp'
    temporary.write_text(raw)
    os.chmod(temporary, 0o600)
    temporary.replace(ROOT/'latest.json')
    (ROOT/result['id']/'report.json').write_text(raw)


def event(message, level='INFO', category='CONTROL', details=None):
    """Append real actions and tool output with source, stage, run ID, category, and UTC time."""
    row = dict(time=timestamp(), level=level, message=message, category=category,
               source='Academic S3 library lab', run=result['id'], stage=result.get('activeStage'), details=details or {})
    result['events'].append(row)
    with (ROOT/result['id']/'events.jsonl').open('a') as output:
        output.write(json.dumps(row)+'\n')
    save()


def snapshot():
    """Serve genuine lab evidence and descriptions of the actual functions to both dashboards."""
    functions = []
    for filename in ['attack_lab.py','library_inventory.py','runtime_probe.py']:
        file = Path(__file__).with_name(filename)
        for node in ast.walk(ast.parse(file.read_text())):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                functions.append(dict(file=str(file), name=node.name, line=node.lineno, description=ast.get_docstring(node) or ''))
    return dict(result, stages=STAGES, functions=functions)


async def enter(key, description):
    """Record the real active step, then allow a short presentation pause so the indicator is visible."""
    result['activeStage'] = key
    result['steps'][key] = 'RUNNING'
    event(description, category='STAGE')
    await asyncio.sleep(2)


async def command(args, filename, structured=False):
    """Execute a fixed command, stream output, enforce a deadline, and retain its actual exit code."""
    event('$ '+' '.join(args), category='COMMAND')
    process = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT, limit=1024*1024)
    lines = []
    try:
        deadline = time.monotonic()+90
        while True:
            line = await asyncio.wait_for(process.stdout.readline(), max(.01, deadline-time.monotonic()))
            if not line:
                break
            line = line.decode(errors='replace').rstrip()
            lines.append(line)
            if len(lines)>250:
                raise RuntimeError('Unexpected tool output volume')
            detail = {}
            if structured:
                try: detail = json.loads(line)
                except ValueError: pass
            category = detail.get('kind','TOOL') if isinstance(detail,dict) else 'TOOL'
            event(line, 'ALERT' if category=='NETWORK_BLOCKED' else 'TOOL', category, detail)
        code = await asyncio.wait_for(process.wait(), 5)
        (ROOT/result['id']/filename).write_text('\n'.join(lines)+'\n')
        if code:
            raise RuntimeError('Command failed with exit '+str(code)+'. See '+filename)
        return '\n'.join(lines)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


async def execute():
    """Copy real boto3 and the app, change a harmless marker, analyze offline, and block on integrity mismatch."""
    global running
    ident = uuid.uuid4().hex
    result.clear()
    result.update(id=ident, state='RUNNING', academic=True, scenario=SCENARIO, started=timestamp(),
                  events=[], steps={key:'NOT REACHED' for key,_ in STAGES}, target='boto3',
                  pattern='Controlled library tampering. Adoli attribution unverified.')
    directory = ROOT/ident
    name = 's3-library-lab-'+ident[:12]
    container_started = False
    try:
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.mkdir(mode=0o700)
        await enter('snapshot','Inspect current source and installed distributions; create a quarantined copy.')
        inv = await asyncio.get_running_loop().run_in_executor(None, inventory)
        result['inventory'] = inv
        result['image'] = inv['image']
        (directory/'inventory.json').write_text(json.dumps(inv,indent=2)+'\n')
        lab = directory/'snapshot'
        app = lab/'app'; app.mkdir(parents=True)
        site = lab/'site'; site.mkdir()
        for file in SOURCE.iterdir():
            if file.is_file() and (file.suffix in ('.py','.js','.html','.css') or file.name in ('requirements.lock','Dockerfile','.dockerignore')):
                shutil.copy2(file,app/file.name)
        await command(['docker','cp',CONTAINER+':'+str(Path(inv['target']).parent),str(site/'boto3')], 'copy.log')
        target = site/'boto3'/'__init__.py'
        trusted = hashlib.sha256(target.read_bytes()).hexdigest()
        result['trustedHash'] = trusted
        result['targetPath'] = str(target)
        (directory/'trusted-manifest.json').write_text(json.dumps({'boto3/__init__.py':trusted})+'\n')
        result['steps']['snapshot'] = 'PASSED'
        event('Verified target imported by aws_ops.py: boto3 at '+inv['target'], category='INVENTORY')
        await enter('tamper','Append a harmless marker to the copied boto3 initializer only.')
        with target.open('a') as file: file.write('\nACADEMIC_LAB_MARKER = "harmless-lab-copy"\n')
        result['actualHash'] = hashlib.sha256(target.read_bytes()).hexdigest()
        if result['actualHash']==trusted:
            raise RuntimeError('Fixture did not change')
        event('Copied library changed after baseline was recorded.', 'ALERT','FILE_TAMPER',
              dict(path=str(target),expected=trusted,actual=result['actualHash']))
        result['steps']['tamper'] = 'PASSED'
        await enter('runtime','Run quarantined forensic analysis of the modified library and S3 Encryptor health endpoint.')
        shutil.copyfile(Path(__file__).with_name('runtime_probe.py'),lab/'runtime_probe.py')
        for file in lab.rglob('*'):
            file.chmod(0o755 if file.is_dir() else 0o644)
        lab.chmod(0o755)
        args = ['docker','run','--rm','--pull','never','--name',name,'--network','none',
                '--read-only','--user','65534:65534','--cap-drop','ALL','--security-opt','no-new-privileges',
                '--memory','256m','--cpus','0.5','--pids-limit','64',
                '--tmpfs','/tmp:rw,nosuid,noexec,size=64m,mode=1777',
                '--mount','type=bind,src='+str(lab)+',dst=/lab,readonly',
                '-e','PYTHONPATH=/lab/site:/lab/app','-e','LAB_SYNTHETIC_CANARY=academic-only-placeholder',
                '-e','AWS_EC2_METADATA_DISABLED=true','--entrypoint','python',inv['image'],'-u','/lab/runtime_probe.py']
        container_started = True
        output = await command(args,'runtime.jsonl',structured=True)
        observations = [json.loads(line) for line in output.splitlines() if line.startswith('{')]
        observed = {item.get('kind') for item in observations}
        required = {'RUNTIME_IMPORT','APP_HEALTH','SYNTHETIC_ENV_READ','CHILD_PROCESS','CHILD_RESULT','NETWORK_BLOCKED','ANALYSIS_COMPLETE'}
        if not required <= observed:
            raise RuntimeError('Missing runtime observations: '+str(required-observed))
        result['steps']['runtime'] = 'PASSED'
        await enter('gate','Compare the copied library against its trusted manifest; reject a changed digest.')
        actual = hashlib.sha256(target.read_bytes()).hexdigest()
        if actual==trusted:
            raise RuntimeError('Integrity mismatch was not detected')
        result['steps']['gate'] = 'BLOCKED'
        event('Library integrity mismatch detected. Lab release path is blocked.', 'DETECTED','HASH_MISMATCH',
              dict(expected=trusted,actual=actual,path=str(target)))
        after = await asyncio.get_running_loop().run_in_executor(None, inventory)
        result['operationalSourceUnchanged'] = inv['fingerprints']==after['fingerprints']
        live = await command(['docker','exec',CONTAINER,'python','-c',
                    'import hashlib;print(hashlib.sha256(open('+repr(inv['target'])+',"rb").read()).hexdigest())'], 'live-library-hash.log')
        result['operationalLibraryUnchanged'] = live.strip()==trusted
        if not result['operationalSourceUnchanged'] or not result['operationalLibraryUnchanged']:
            raise RuntimeError('Operational source or library changed during verification')
        result['state'] = 'BLOCKED'
        event('Operational source and boto3 hashes verified unchanged. Later registry and cloud stages were not reached.', 'BLOCKED','CONTAINMENT')
    except Exception as exc:
        result['state'] = 'ERROR'
        key = result.get('activeStage')
        if key: result['steps'][key] = 'ERROR'
        event(type(exc).__name__+': '+str(exc),'ERROR','FAILURE')
    finally:
        if container_started:
            cleanup = await asyncio.create_subprocess_exec('docker','rm','-f',name,
                         stdout=asyncio.subprocess.DEVNULL,stderr=asyncio.subprocess.DEVNULL)
            await cleanup.wait()
        result['finished'] = timestamp()
        save()
        running = False


if (ROOT/'latest.json').exists():
    result = json.loads((ROOT/'latest.json').read_text())
    if result.get('state')=='RUNNING':
        result['state']='INTERRUPTED'
        save()
