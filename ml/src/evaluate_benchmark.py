"""One-time frozen-model comparison on a new official test shard.

Excludes domains and near-duplicate content present in the earlier download.
Do not adjust the candidate based on these results and reuse this benchmark.
"""
import hashlib
import json
import math
from collections import Counter

import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from threadpoolctl import threadpool_limits

from download_data import text_from_html
from prepare_data import DATA, clean, url_info, write_rows
from preprocess import preprocess
from train_model import metrics, predict as baseline_predict


def predict_exported(model, text):
    tokens = preprocess(text)
    counts = Counter(tokens)
    counts.update(a + " " + b for a, b in zip(tokens, tokens[1:]))
    values = [(model['features'][key], (1 + math.log(n))) for key, n in counts.items() if key in model['features']]
    norm = math.sqrt(sum((idf * tf) ** 2 for (idf, _), tf in values))
    raw = model['intercept'] + (sum(idf * tf * weight for (idf, weight), tf in values) / norm if norm else 0)
    prob = 1 / (1 + math.exp(-raw)) if raw >= 0 else math.exp(raw) / (1 + math.exp(raw))
    return prob, len(values)


def main():
    out = DATA / 'improved'
    report_file = out / 'benchmark.json'
    if report_file.exists():
        raise RuntimeError('Benchmark already evaluated. Preserve its result; do not tune and rerun.')
    model_bytes = (out / 'model.json').read_bytes()
    model = json.loads(model_bytes)
    # Read old examples only to exclude overlaps; their labels do not enter fit.
    old = [json.loads(line) for name in ('phreshphish_starter.jsonl', 'zenodo_content.jsonl') for line in (DATA / 'prepared' / name).open()]
    old_domains = {url_info(r['url'])[1] for r in old}
    old_tokens = {' '.join(preprocess(r['text'])) for r in old}
    shard = DATA / 'raw/phreshphish/test-000.parquet'
    files = json.loads((DATA / 'raw/phreshphish/pinned-files.json').read_text())
    item = next(f for f in files if f['path'] == 'data/test-000.parquet')
    assert hashlib.sha256(shard.read_bytes()).hexdigest() == item['lfs']['oid']
    drops = Counter()
    incoming = []
    for batch in pq.ParquetFile(shard).iter_batches(batch_size=32):
        for r in batch.to_pylist():
            if r['lang'] != 'en': drops['non_english'] += 1; continue
            try: _, domain = url_info(r['url'])
            except (ValueError, UnicodeError): drops['invalid_url'] += 1; continue
            if domain in old_domains: drops['old_domain'] += 1; continue
            text = text_from_html(r['html'] or '')
            if ' '.join(preprocess(text)) in old_tokens: drops['old_token_text'] += 1; continue
            incoming.append({'text': text, 'url': r['url'], 'label': {'phish': 'phishing', 'benign': 'legitimate'}[r['label']], 'language': 'en', 'source': 'PhreshPhish official test-000', 'date': str(r['date'])})
    rows, audit = clean(incoming)
    drops.update(r['exclusion_reason'] for r in audit)
    print('Novel records before template exclusion:', len(rows), flush=True)
    # Fixed label-blind hashing avoids fitting vocabulary on the new benchmark.
    vec = HashingVectorizer(tokenizer=preprocess, token_pattern=None, lowercase=False,
                            ngram_range=(3, 5), n_features=2**20, alternate_sign=False, norm='l2')
    with threadpool_limits(limits=1):
        reference = vec.transform([r['text'] for r in old])
        matrix = vec.transform([r['text'] for r in rows])
        eligible = matrix.getnnz(axis=1) >= 10
        keep = []
        for start in range(0, len(rows), 32):
            similarities = cosine_similarity(matrix[start:start + 32], reference, dense_output=False).tocoo()
            similar = {start + int(i) for i, value in zip(similarities.row, similarities.data) if value >= .90 and eligible[start + int(i)]}
            keep.extend(i for i in range(start, min(start + 32, len(rows))) if i not in similar)
            drops['old_near_template'] += len(similar)
    rows = [rows[i] for i in keep]
    if len({r['label'] for r in rows}) != 2:
        raise RuntimeError('Benchmark lacks both classes after overlap filtering')
    labels = [r['label'] for r in rows]
    baseline = json.loads((DATA / 'artifacts/model.candidate.json').read_text())
    baseline_scores = [baseline_predict(baseline, r['text']) for r in rows]
    improved_scores = [predict_exported(model, r['text']) for r in rows]
    old_metrics = metrics(labels, [p[0] == 'phishing' and p[1] >= .7 and p[3] >= 20 for p in baseline_scores])
    new_metrics = metrics(labels, [p >= model['warning_threshold'] and known >= 2 for p, known in improved_scores])
    status = ['inconclusive' if known < 2 else 'phishing' if p >= model['warning_threshold'] else 'no_phishing_detected' if p <= model['clear_threshold'] else 'inconclusive' for p, known in improved_scores]
    write_rows(out / 'benchmark_rows.jsonl', rows)
    write_rows(out / 'benchmark_predictions.jsonl', [dict(url=r['url'], actual_label=r['label'], model_score=p, known_features=k, status=s) for r, (p, k), s in zip(rows, improved_scores, status)])
    result = {'model_sha256': hashlib.sha256(model_bytes).hexdigest(), 'shard_sha256': hashlib.sha256(shard.read_bytes()).hexdigest(), 'counts': dict(Counter(labels)), 'excluded': dict(drops), 'domains': len({r['domain'] for r in rows}),
              'baseline_warning_policy': old_metrics, 'improved_warning_policy': new_metrics, 'improved_statuses': dict(Counter(status)),
              'phishing_with_low_score': sum(r['label'] == 'phishing' and s == 'no_phishing_detected' for r, s in zip(rows, status)),
              'limitations': ['One English test shard, convenience sample, not live traffic or all languages.', 'Domains and exact token copies excluded across all earlier downloads; near-template exclusion is heuristic.', 'Multiple pages from a novel domain may remain; observations are correlated.', 'URL lookup excluded from scoring; feeds may overlap benchmark.', 'Frozen candidate: no tuning against this benchmark.']}
    assert (out / 'model.json').read_bytes() == model_bytes
    report_file.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
