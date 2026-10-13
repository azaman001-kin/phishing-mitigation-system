"""Export the earlier improved text model and sharded URL lookup for PHP.

Preserve original feed timestamps; exporting does not refresh a snapshot.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / 'ml/data'
BACKEND = ROOT / 'phishing-mitigation-system/backend'


def export_lookup():
    directory = BACKEND / 'data/known-phishing'
    directory.mkdir(parents=True, exist_ok=True)
    shards = {f'{i:02x}': {} for i in range(256)}
    with (DATA / 'cleaned/known_phishing_urls.jsonl').open() as source:
        for line in source:
            r = json.loads(line)
            h = hashlib.sha256(r['url_key'].encode()).hexdigest()
            shards[h[:2]][h] = {'url_key': r['url_key'], 'sources': r['sources']}
    hashes = {}
    for key, rows in shards.items():
        value = (json.dumps(rows, ensure_ascii=False, separators=(',', ':')) + '\n').encode()
        temporary = directory / f'{key}.tmp'
        temporary.write_bytes(value)
        temporary.replace(directory / f'{key}.json')
        hashes[key] = hashlib.sha256(value).hexdigest()
    feeds = json.loads((DATA / 'cleaned/feed_report.json').read_text())
    meta = {'snapshot_at': min(feeds['snapshot_download_times'].values()), 'entries': feeds['unique_url_keys'], 'shards': hashes, 'sources': feeds['snapshot_download_times']}
    temporary = directory / 'metadata.tmp'
    temporary.write_text(json.dumps(meta, indent=2) + '\n')
    temporary.replace(directory / 'metadata.json')
    print('Exported', meta['entries'], 'known URL keys')


def main():
    model_bytes = (DATA / 'improved/model.json').read_bytes()
    fingerprint = hashlib.sha256(model_bytes).hexdigest()
    parity = json.loads((DATA / 'improved/php_parity.json').read_text())
    if parity.get('model_sha256') != fingerprint or not parity.get('token_and_evidence_parity'):
        raise ValueError('Run PHP inference parity on this candidate before exporting it')
    export_lookup()
    value = model_bytes
    temporary = BACKEND / 'training/model/improved.tmp'
    temporary.write_bytes(value)
    temporary.replace(BACKEND / 'training/model/improved.json')
    print('Exported local model')


if __name__ == '__main__':
    main()
