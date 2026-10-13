"""Regression checks for current snapshot timestamps and model-safe refreshes."""
import bz2
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / 'src'))
import prepare_feeds
import export_runtime
import refresh_feeds


class FeedRefreshTests(unittest.TestCase):
    def test_retained_old_snapshots_do_not_expire_new_lookup_or_replace_model(self):
        with tempfile.TemporaryDirectory() as directory:
            data = pathlib.Path(directory) / 'data'
            feeds = data / 'raw/feeds'
            feeds.mkdir(parents=True)
            (feeds / 'openphish.txt').write_text('https://reported.invalid/login\n')
            (feeds / 'phishtank.json.bz2').write_bytes(bz2.compress(json.dumps([
                {'url': 'https://reported.invalid/login', 'verified': 'yes', 'online': 'yes'}
            ]).encode()))
            times = {'raw/feeds/openphish.txt': '2026-10-12T06:00:00+00:00',
                     'raw/feeds/phishtank.json.bz2': '2026-10-12T06:01:00+00:00',
                     'raw/feeds/snapshots/old/openphish.txt': '2000-01-01T00:00:00+00:00'}
            (data / 'manifest.json').write_text(json.dumps({'downloads': {n: {'downloaded_at': t} for n, t in times.items()}}))
            backend = pathlib.Path(directory) / 'backend'
            model = backend / 'training/model/improved.json'
            model.parent.mkdir(parents=True)
            model.write_bytes(b'preserve-the-current-deployed-model')
            with patch.object(prepare_feeds, 'DATA', data), patch.object(export_runtime, 'DATA', data), patch.object(export_runtime, 'BACKEND', backend):
                prepare_feeds.main()
                export_runtime.export_lookup()
            meta = json.loads((backend / 'data/known-phishing/metadata.json').read_text())
            self.assertEqual(meta['snapshot_at'], times['raw/feeds/openphish.txt'])
            self.assertEqual(len(meta['sources']), 2)
            self.assertEqual(model.read_bytes(), b'preserve-the-current-deployed-model')
            self.assertTrue(all(hashlib.sha256((backend / f'data/known-phishing/{s}.json').read_bytes()).hexdigest() == h for s, h in meta['shards'].items()))

    def test_invalid_second_provider_preserves_active_snapshots(self):
        with tempfile.TemporaryDirectory() as directory:
            data = pathlib.Path(directory)
            active = data / 'raw/feeds'
            active.mkdir(parents=True)
            (active / 'openphish.txt').write_text('old-openphish')
            (active / 'phishtank.json.bz2').write_bytes(b'old-phishtank')
            new_open = data / 'new-open.txt'
            new_open.write_text('https://reported.invalid/login\n')
            new_tank = data / 'new-tank.bz2'
            new_tank.write_bytes(bz2.compress(b'[]'))
            with patch.object(refresh_feeds.downloads, 'ROOT', data), patch.object(refresh_feeds.downloads, 'download', side_effect=[new_open, new_tank]):
                with self.assertRaises(ValueError): refresh_feeds.main()
            self.assertEqual((active / 'openphish.txt').read_text(), 'old-openphish')
            self.assertEqual((active / 'phishtank.json.bz2').read_bytes(), b'old-phishtank')


if __name__ == '__main__':
    unittest.main()
