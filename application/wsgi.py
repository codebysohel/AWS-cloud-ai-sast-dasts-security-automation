"""Serve the local browser UI and API from one production WSGI endpoint."""
from pathlib import Path
from urllib.parse import urlsplit

from flask import Response, jsonify, request, send_from_directory
from app import app

ROOT = Path(__file__).resolve().parent


@app.before_request
def reject_cross_origin_posts():
    origin = request.headers.get('Origin')
    if request.method == 'POST' and origin:
        parsed = urlsplit(origin)
        if parsed.scheme not in ('http', 'https') or parsed.netloc != request.host:
            return jsonify(success=False, message='Cross-origin requests are not allowed.'), 403


@app.after_request
def response_headers(response):
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['X-Frame-Options'] = 'DENY'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'no-store'
    response.headers['Content-Security-Policy'] = (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"
    )
    return response


@app.get('/')
def index():
    return send_from_directory(ROOT, 'index.html')


@app.get('/app.js')
def javascript():
    content = (ROOT / 'app.js').read_text()
    content = content.replace('const API = "http://localhost:5000";',
                              'const API = window.location.origin;')
    return Response(content, mimetype='application/javascript')


@app.get('/styles.css')
def stylesheet():
    return send_from_directory(ROOT, 'styles.css')

@app.after_request
def audit_encryptor_response(response):
    """Record operation outcomes only. Never serialize request data, object keys or response messages."""
    routes = {'/api/apply': 'Apply', '/api/verify': 'Verify', '/api/upload': 'Upload'}
    if request.method != 'POST' or request.path not in routes:
        return response
    import json
    from datetime import datetime, timezone
    from uuid import uuid4
    try:
        payload = response.get_json(silent=True) or {}
        event = {'schema': 'secure-s3.audit.v1', 'id': uuid4().hex,
                 'timestamp': datetime.now(timezone.utc).isoformat(), 'operation': routes[request.path],
                 'success': payload.get('success') is True, 'http': response.status_code}
        # Bucket names below come only from a completed application response.
        if isinstance(payload.get('bucket'), str):
            event['bucket'] = payload['bucket']
        if request.path == '/api/apply':
            event['steps'] = [(s['name'].split(' (')[0],s['status']) for s in payload.get('steps',[])]
        if request.path == '/api/verify':
            event['checks'] = {k:v.get('ok') is True for k,v in payload.get('checks',{}).items()}
        if request.path == '/api/upload' and 'result' in payload:
            event['verifiedSseKms'] = payload['result'].get('encryptedAtRest') is True
        print(json.dumps(event,separators=(',',':')),flush=True)
    except (ValueError,TypeError,AttributeError,KeyError,OSError):
        app.logger.warning('Encryptor audit record could not be emitted')
    return response
