"""Review wrong-result reports before any of them can become training data.

A report is a claim, not a label. Nothing is exported until a person confirms it here,
and exported rows are only candidates for a new, separately evaluated run.

  review_feedback.py list
  review_feedback.py show ID
  review_feedback.py confirm ID [--note TEXT]
  review_feedback.py reject ID [--note TEXT]
  review_feedback.py export OUT.jsonl
"""
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from page_features import normalize_url, valid_context
from prepare_feeds import lookup_key

ROOT = Path(__file__).resolve().parents[2]
REPORTS = ROOT / 'phishing-mitigation-system/backend/data/feedback/reports.jsonl'
LOOKUP = ROOT / 'phishing-mitigation-system/backend/data/known-phishing'
REVIEWS = ROOT / 'ml/data/feedback/reviews.json'


def load_reports(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def load_reviews():
    return json.loads(REVIEWS.read_text()) if REVIEWS.exists() else {}


def on_feed(url):
    """Whether the current provider snapshot lists this exact URL (evidence, not proof)."""
    try:
        key = lookup_key(url)
    except (ValueError, UnicodeError):
        return None
    digest = hashlib.sha256(key.encode()).hexdigest()
    shard = LOOKUP / f'{digest[:2]}.json'
    return digest in json.loads(shard.read_text()) if shard.exists() else None


def find(reports, report_id):
    match = [r for r in reports if r['id'] == report_id]
    if not match:
        raise SystemExit(f'No report with id {report_id}')
    return match[0]


def show_list(reports, reviews):
    if not reports:
        print('No reports yet.')
        return
    print(f"{'id':16}  {'received':16}  {'claim':10}  {'verdict':22}  {'review':9}  {'on feed':7}  url")
    for r in reports:
        v = r['verdict']
        score = '' if v.get('phishing_score') is None else f" {v['phishing_score']:.3f}"
        feed = {True: 'yes', False: 'no', None: '?'}[on_feed(r['page_url'])]
        review = reviews.get(r['id'], {}).get('decision', 'pending')
        print(f"{r['id']:16}  {r['received_at'][:16]:16}  {r['correction']:10}  {(v['status'] + score):22}  {review:9}  {feed:7}  {r['page_url'][:70]}")


def show_one(report, reviews):
    print(json.dumps({k: v for k, v in report.items() if k != 'page_text'}, indent=2))
    print('review:', reviews.get(report['id'], 'pending'))
    print('listed on current feed:', on_feed(report['page_url']))
    print('text excerpt:', report['page_text'][:1200] or '(no text captured)')


def decide(report, decision, note):
    reviews = load_reviews()
    reviews[report['id']] = {'decision': decision, 'note': note or '', 'reviewed_at': datetime.now(timezone.utc).isoformat()}
    REVIEWS.parent.mkdir(parents=True, exist_ok=True)
    REVIEWS.write_text(json.dumps(reviews, indent=2) + '\n')
    print(f"{report['id']} marked {decision}")


def export(reports, reviews, out):
    if out.exists():
        raise SystemExit(f'{out} exists; choose a new file so earlier exports stay reproducible')
    rows, skipped = [], {}
    for r in reports:
        if reviews.get(r['id'], {}).get('decision') != 'confirmed':
            continue
        reason = None if r['page_text'].strip() else 'no_text'
        if reason is None and not valid_context(r.get('page_context')):
            reason = 'no_page_structure'
        if reason:
            skipped[reason] = skipped.get(reason, 0) + 1
            continue
        # Same fields as pipeline source rows; language and duplicates are checked by the next run's cleaning.
        rows.append({'url': normalize_url(r['page_url']), 'label': r['correction'], 'text': r['page_text'],
                     'language': None, 'page_context': r['page_context'], 'source': 'user_feedback',
                     'source_shard': None, 'date': r['received_at'], 'report_id': r['id'],
                     'reported_verdict': r['verdict'], 'model_sha256': r.get('model_sha256')})
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(''.join(json.dumps(row, ensure_ascii=False) + '\n' for row in rows))
    print(f'Exported {len(rows)} confirmed reports to {out}; skipped {skipped or "none"}')


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--reports', type=Path, default=REPORTS)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('list')
    sub.add_parser('show').add_argument('id')
    for name in ('confirm', 'reject'):
        p = sub.add_parser(name)
        p.add_argument('id')
        p.add_argument('--note')
    sub.add_parser('export').add_argument('out', type=Path)
    args = parser.parse_args()
    reports, reviews = load_reports(args.reports), load_reviews()
    if args.command == 'list':
        show_list(reports, reviews)
    elif args.command == 'show':
        show_one(find(reports, args.id), reviews)
    elif args.command in ('confirm', 'reject'):
        decide(find(reports, args.id), f'{args.command}ed', args.note)
    else:
        export(reports, reviews, args.out)


if __name__ == '__main__':
    main()
