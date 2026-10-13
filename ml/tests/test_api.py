"""Real local HTTP checks; listed phishing URLs are data, never visited."""
import json
import argparse
import hashlib
import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parents[2]
php = ROOT / 'ml/.runtime/php-8.4.26/sapi/cli/php'
backend = ROOT / 'phishing-mitigation-system/backend'
parser = argparse.ArgumentParser()
parser.add_argument('--model', type=pathlib.Path, default=backend / 'training/model/improved.json')
args = parser.parse_args()
with tempfile.TemporaryDirectory(prefix='phishing-api-tests-') as tmp:
    model = pathlib.Path(tmp) / 'model.json'
    shutil.copyfile(args.model, model)
    # Provider snapshots expire. HTTP behavior tests use controlled fixtures;
    # deployment freshness is checked separately, not assumed here.
    known = 'https://reported.invalid/login'
    lookup = pathlib.Path(tmp) / 'lookup'
    lookup.mkdir()
    key = hashlib.sha256(known.encode()).hexdigest()
    shards = {}
    for number in range(256):
        shard = f'{number:02x}'
        value = json.dumps({key: {'url_key': known, 'sources': ['test-provider']}} if shard == key[:2] else {}).encode()
        (lookup / f'{shard}.json').write_bytes(value)
        shards[shard] = hashlib.sha256(value).hexdigest()
    metadata = {'snapshot_at': datetime.now(timezone.utc).isoformat(), 'shards': shards}
    (lookup / 'metadata.json').write_text(json.dumps(metadata))
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    env = dict(os.environ, PHISHING_MODEL_PATH=str(model), PHISHING_LOOKUP_DIR=str(lookup))
    with (pathlib.Path(tmp) / 'server.log').open('w') as log:
        server = subprocess.Popen([str(php), '-S', f'127.0.0.1:{port}', '-t', str(backend)], env=env, stdout=log, stderr=log)
        try:
            endpoint = f'http://127.0.0.1:{port}/api/classify.php'
            def request(value=None, method='POST', raw=None):
                body = raw if raw is not None else json.dumps(value).encode() if value is not None else None
                req = urllib.request.Request(endpoint, data=body, method=method, headers={'Content-Type': 'application/json'})
                try: response = urllib.request.urlopen(req, timeout=10)
                except urllib.error.HTTPError as error: response = error
                with response:
                    content = response.read()
                    return response.status, json.loads(content) if content else None
            for _ in range(100):
                try:
                    with socket.create_connection(('127.0.0.1', port), timeout=.1): break
                except OSError: time.sleep(.05)
            else: raise RuntimeError('PHP test server did not start')
            assert request(method='OPTIONS')[0] == 204
            assert request(method='GET')[0] == 405
            assert request(raw=b'{')[0] == 400
            assert request({'page_url': 'https://unknown.invalid/', 'page_text': []})[0] == 400
            assert request(raw=b'x' * 2_000_001)[0] == 413
            assert request({'mode': 'invalid', 'page_url': known})[0] == 400
            status, data = request({'mode': 'url', 'page_url': known})
            assert status == 200 and data['status'] == 'phishing' and data['source'] == 'known_url', data
            status, data = request({'mode': 'url', 'page_url': 'https://unknown.invalid/'})
            assert status == 200 and data['status'] == 'pending' and data['lookup']['status'] == 'no_match', data
            status, data = request({'page_url': known, 'page_text': ''})
            assert status == 200 and data['source'] == 'known_url' and data['status'] == 'phishing', data
            status, data = request({'page_url': 'https://unknown.invalid/', 'page_text': ''})
            assert status == 200 and data['status'] == 'inconclusive', data
            status, data = request({'page_url': 'https://unknown.invalid/', 'page_text': 'Welcome to our online store. Browse products and compare prices.'})
            assert status == 200 and data['source'] == 'content_model', data
            metadata['snapshot_at'] = '2000-01-01T00:00:00Z'
            (lookup / 'metadata.json').write_text(json.dumps(metadata))
            status, data = request({'mode': 'url', 'page_url': known})
            assert status == 200 and data['status'] == 'pending' and data['lookup']['status'] == 'stale', data
            metadata['snapshot_at'] = datetime.now(timezone.utc).isoformat()
            (lookup / 'metadata.json').write_text(json.dumps(metadata))
            ascii_result = request({'page_url': 'https://unknown.invalid/', 'page_text': 'verify your account immediately'})[1]
            unicode_result = request({'page_url': 'https://unknown.invalid/', 'page_text': 'verify\u00a0your\u00a0account\u00a0immediately'})[1]
            assert ascii_result['status'] == unicode_result['status']
            assert abs(ascii_result['phishing_score'] - unicode_result['phishing_score']) < 1e-12
            from sys import path
            path.insert(0,str(ROOT/'ml/src'))
            from page_features import COUNTS
            context = dict(version=1,**dict.fromkeys(COUNTS,0))
            payload = {'page_url':'https://unknown.invalid/','page_text':'verify account','page_context':context}
            assert request(payload)[0] == 200
            for bad in [dict(context,inputs=-1),dict(context,external_forms=1),dict(context,inputs=True),dict(context,inputs=10001),dict(context,password_value='secret')]:
                assert request(dict(payload,page_context=bad))[0] == 400
            model.unlink()
            assert request({'mode': 'url', 'page_url': 'https://unknown.invalid/'})[1]['status'] == 'pending'
            assert request({'page_url': 'https://unknown.invalid/', 'page_text': 'test content'})[0] == 503
            assert request({'page_url': known, 'page_text': ''})[1]['source'] == 'known_url'
            print('23 HTTP API checks passed: URL lookup, content parity, bounded context validation, fallback, missing model, and isolated logging.')
        finally:
            server.terminate()
            server.wait(timeout=10)
