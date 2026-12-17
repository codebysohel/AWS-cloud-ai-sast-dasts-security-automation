"""Quarantined analysis harness. Emits observed events and denies every socket connection."""
import sys
import json
import os
from datetime import datetime, timezone


def emit(kind, **details):
    """Write one structured observation without environment values or request data."""
    print(json.dumps(dict(schema='academic.s3-library-lab.v1', time=datetime.now(timezone.utc).isoformat(), kind=kind, **details)), flush=True)


def audit(name, args):
    """Observe the selected Python audit events. Stop a socket connection before the OS call."""
    if name == 'socket.connect':
        emit('NETWORK_BLOCKED', destination='192.0.2.1:443', control='Python audit hook', sentBytes=0)
        raise PermissionError('Academic lab blocks connections before network access')
    if name == 'subprocess.Popen':
        emit('CHILD_PROCESS', executable=str(args[0]), purpose='Explicit benign harness probe')
    if name == 'open' and str(args[0]).endswith('/boto3/__init__.py'):
        emit('LIBRARY_OPEN', path=str(args[0]))


sys.addaudithook(audit)
import boto3
emit('RUNTIME_IMPORT', library='boto3', version=boto3.__version__, path=boto3.__file__,
     marker=getattr(boto3, 'ACADEMIC_LAB_MARKER', None))
from wsgi import app
response = app.test_client().get('/api/health')
emit('APP_HEALTH', http=response.status_code, status=response.json.get('status'))
if response.status_code != 200 or response.json != {'status':'ok'}:
    raise RuntimeError('Isolated application health verification failed')
if getattr(boto3, 'ACADEMIC_LAB_MARKER', None) != 'harmless-lab-copy':
    raise RuntimeError('The copied dependency was not loaded')
value = os.environ['LAB_SYNTHETIC_CANARY']
emit('SYNTHETIC_ENV_READ', variable='LAB_SYNTHETIC_CANARY', synthetic=True, valueLogged=False)
del value
import subprocess
child = subprocess.run([sys.executable, '-c', 'print("ACADEMIC_CHILD_OK")'], capture_output=True, text=True, check=True)
emit('CHILD_RESULT', exitCode=child.returncode, expectedMarker=child.stdout.strip() == 'ACADEMIC_CHILD_OK')
import socket
try:
    with socket.socket() as connection:
        connection.connect(('192.0.2.1', 443))
    raise RuntimeError('Network guard did not block the probe')
except PermissionError:
    emit('NETWORK_PROBE_FINISHED', outcome='Blocked before connect', payloadSent=False)
emit('ANALYSIS_COMPLETE', scope='Synthetic harness actions in a quarantined copy')
