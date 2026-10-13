"""Fetch new timestamped snapshots, validate both, then rebuild PHP lookup.

Old snapshots are retained. A failed provider prevents publishing the update.
This contacts feed providers only, never the listed phishing websites.
"""
import bz2
import json
from datetime import datetime, timezone

import download_data as downloads
from prepare_feeds import main as prepare
from export_runtime import export_lookup


def main():
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    files = []
    for name, url in [('openphish.txt', 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt'), ('phishtank.json.bz2', 'https://data.phishtank.com/data/online-valid.json.bz2')]:
        relative = f'raw/feeds/snapshots/{stamp}/{name}'
        path = downloads.download(url, relative)
        if name.endswith('.bz2'):
            rows = json.loads(bz2.decompress(path.read_bytes()))
            if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) and r.get('verified') == 'yes' and r.get('online') == 'yes' and str(r.get('url', '')).startswith(('http://', 'https://')) for r in rows):
                raise ValueError('Invalid PhishTank snapshot')
        else:
            rows = path.read_text().splitlines()
            if not rows or not all(r.startswith(('http://', 'https://')) for r in rows):
                raise ValueError('Invalid OpenPhish snapshot')
        files.append((name, relative, path))
    for name, relative, path in files:
        target = downloads.ROOT / 'raw/feeds' / name
        temporary = target.with_suffix(target.suffix + '.new')
        temporary.write_bytes(path.read_bytes())
        temporary.replace(target)
        downloads.manifest['downloads'][f'raw/feeds/{name}'] = downloads.manifest['downloads'][relative]
    downloads.save_manifest()
    prepare()
    export_lookup()


if __name__ == '__main__':
    main()
