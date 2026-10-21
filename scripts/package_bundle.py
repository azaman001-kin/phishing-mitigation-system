"""Build a self-contained zip for running the system on another computer (Windows, macOS, Linux).

Git ignores the model and the URL snapshot, so a clone cannot run the classifier.
This bundle adds them, verifies the model against its evaluation record, and leaves out
saved mistake reports (they can contain personal page text). Standard library only.

  python scripts/package_bundle.py [--out dist]
"""
import argparse
import hashlib
import json
import subprocess
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SYSTEM = ROOT / 'phishing-mitigation-system'
MODEL = SYSTEM / 'backend/training/model/context-20261013-normalized.json'
LOOKUP = SYSTEM / 'backend/data/known-phishing'
EVALUATED = ROOT / 'ml/data/runs/context-20261013-normalized/benchmark.json'
EVALUATED_MODEL = '9778dd134afd4fa48fe705edccbc651f1290b787f3af203eed244a01c3e16f8a'
EXCLUDED_DIRS = {SYSTEM / 'backend/data/feedback'}

HOW_TO_RUN = """AI Phishing Mitigation - running it on this computer
=====================================================

1. Install PHP 8.1 or newer.
   Windows: Laragon (https://laragon.org) is easiest, or the latest "x64 Non Thread Safe"
   zip from https://windows.php.net/download/ unpacked to a folder.
   macOS: brew install php     Linux: sudo apt install php-cli php-mbstring

2. Start the backend and keep its window open:
   Windows: double-click scripts\\start-backend.bat
            (if PHP is elsewhere: set PHISHING_PHP=C:\\path\\to\\php.exe first)
   macOS/Linux: sh scripts/start-backend.sh
   It checks PHP, the model and the URL snapshot, then serves http://127.0.0.1:8088.

3. Load the extension in Google Chrome (or Edge, Brave):
   open chrome://extensions, switch on Developer mode, click "Load unpacked",
   choose the folder phishing-mitigation-system\\extension, then pin it from the
   puzzle-piece menu.

4. Browse normally. Reported phishing URLs warn at once; other pages are scored
   after they load. Click the extension icon for the verdict and the reasons.

Notes
- The known-phishing URL snapshot in this bundle is dated {snapshot}. After 48 hours
  the URL check reports "stale" and only content analysis runs; see the main README
  to refresh it (needs the Python environment in ml/).
- Mistake reports are saved in phishing-mitigation-system\\backend\\data\\feedback.
- Managed school or work computers may block Developer mode extensions.
"""


def sha256(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            digest.update(chunk)
    return digest.hexdigest()


def files_to_pack():
    for path in sorted(SYSTEM.rglob('*')):
        if path.is_file() and not any(parent in EXCLUDED_DIRS for parent in path.parents):
            yield path
    for name in ('start-backend.php', 'start-backend.bat', 'start-backend.sh'):
        yield ROOT / 'scripts' / name
    yield ROOT / 'README.md'


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', type=Path, default=ROOT / 'dist')
    args = parser.parse_args()
    if not MODEL.exists():
        raise SystemExit(f'Model missing: {MODEL}')
    model_hash = sha256(MODEL)
    recorded = json.loads(EVALUATED.read_text())['model_sha256'] if EVALUATED.exists() else EVALUATED_MODEL
    if model_hash != recorded:
        raise SystemExit(f'Model hash {model_hash} does not match the evaluation record {recorded}')
    metadata = json.loads((LOOKUP / 'metadata.json').read_text())
    snapshot = metadata['snapshot_at']
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(snapshot)).total_seconds() / 3600
    if age > 24:
        print(f'Warning: URL snapshot is {age:.0f} hours old; refresh feeds first so the bundle stays usable longer.')
    try:
        commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
        dirty = bool(subprocess.run(['git', 'status', '--porcelain'], cwd=ROOT, capture_output=True, text=True).stdout.strip())
    except (OSError, subprocess.CalledProcessError):
        commit, dirty = None, None
    stamp = datetime.now(timezone.utc).strftime('%Y%m%d-%H%M')
    args.out.mkdir(parents=True, exist_ok=True)
    target = args.out / f'phishing-mitigation-bundle-{stamp}.zip'
    if target.exists():
        raise SystemExit(f'{target} already exists')
    top = 'phishing-mitigation-bundle'
    files = list(files_to_pack())
    manifest = {'created_at': datetime.now(timezone.utc).isoformat(), 'git_commit': commit, 'uncommitted_changes': dirty,
                'model_sha256': model_hash, 'url_snapshot_at': snapshot, 'url_entries': metadata.get('entries'), 'files': len(files)}
    with zipfile.ZipFile(target, 'w', zipfile.ZIP_DEFLATED, compresslevel=9) as bundle:
        for path in files:
            bundle.write(path, f'{top}/{path.relative_to(ROOT).as_posix()}')
        bundle.writestr(f'{top}/HOW-TO-RUN.txt', HOW_TO_RUN.format(snapshot=snapshot).replace('\n', '\r\n'))
        bundle.writestr(f'{top}/bundle-manifest.json', json.dumps(manifest, indent=2) + '\n')
    print(f'Bundle written: {target} ({target.stat().st_size / 1e6:.1f} MB, {len(files)} files)')
    print(f'Model {model_hash[:12]}… verified; URL snapshot {snapshot} ({age:.0f} h old); commit {commit or "unknown"}'
          + (' with uncommitted changes' if dirty else ''))


if __name__ == '__main__':
    main()
