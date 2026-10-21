"""Only confirmed reports with captured evidence may leave the review tool."""
import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'ml/src'))
import review_feedback

COUNTS = dict(version=1, forms=1, passwords=1, inputs=2, hidden_inputs=0, links=3, iframes=0, scripts=1,
              external_forms=0, insecure_forms=0, empty_forms=0, external_links=1)


def report(id_, correction, text='Sign in to continue', context=COUNTS):
    return {'id': id_, 'received_at': '2026-10-21T10:00:00+00:00', 'page_url': f'https://{id_}.invalid/login',
            'correction': correction, 'verdict': {'status': 'phishing', 'source': 'content_model', 'phishing_score': 0.6},
            'page_text': text, 'page_context': context, 'note': '', 'model_sha256': 'abc'}


class ReviewTests(unittest.TestCase):
    def test_only_confirmed_reports_with_evidence_are_exported(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = pathlib.Path(tmp)
            reports = [report('a', 'legitimate'), report('b', 'phishing'), report('c', 'legitimate', text=''),
                       report('d', 'legitimate', context=None), report('e', 'phishing')]
            path = tmp / 'reports.jsonl'
            path.write_text(''.join(json.dumps(r) + '\n' for r in reports))
            with patch.object(review_feedback, 'REVIEWS', tmp / 'reviews.json'), patch.object(review_feedback, 'LOOKUP', tmp / 'lookup'), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                loaded = review_feedback.load_reports(path)
                for id_ in 'acd':
                    review_feedback.decide(review_feedback.find(loaded, id_), 'confirmed', None)
                review_feedback.decide(review_feedback.find(loaded, 'b'), 'rejected', 'still phishing')
                review_feedback.show_list(loaded, review_feedback.load_reviews())
                out = tmp / 'export.jsonl'
                review_feedback.export(loaded, review_feedback.load_reviews(), out)
                rows = [json.loads(line) for line in out.read_text().splitlines()]
                self.assertEqual([r['report_id'] for r in rows], ['a'])
                self.assertEqual(rows[0]['label'], 'legitimate')
                self.assertEqual(rows[0]['source'], 'user_feedback')
                self.assertIn("skipped {'no_text': 1, 'no_page_structure': 1}", output.getvalue())
                self.assertIn('pending', output.getvalue())
                with self.assertRaises(SystemExit):
                    review_feedback.export(loaded, review_feedback.load_reviews(), out)


if __name__ == '__main__':
    unittest.main()
