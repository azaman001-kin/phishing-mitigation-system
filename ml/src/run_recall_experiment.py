"""Run the prepare, train and evaluate stages of a frozen recall experiment.

Preserve completed artifacts and exclude previously evaluated examples.
"""
import argparse
import hashlib
import json
import multiprocessing
import platform
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pyarrow.parquet as pq
from sklearn.feature_extraction.text import HashingVectorizer, TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.metrics.pairwise import linear_kernel
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from threadpoolctl import threadpool_limits
import sklearn

from download_data import text_from_html
from evaluate_benchmark import predict_exported
from improve_model import export_model, quality
from prepare_data import clean, group_templates, url_info, write_rows
from preprocess import preprocess

ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / 'ml/data'
OUT = DATA / 'runs/recall-20261012'
TARGETS = {'phishing_precision': .90, 'phishing_recall': .80, 'false_positive_rate': .05}
CONFIGS = [{'algorithm': 'tfidf_logistic', 'C': c, 'min_df': df} for df in (1, 3) for c in (.1, 1., 3.)]
GRID = np.arange(.05, .951, .025)


def read(path):
    return [json.loads(line) for line in path.open()]


def save(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2) + '\n')


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def old_examples():
    return [r for name in ('phreshphish_starter.jsonl', 'zenodo_content.jsonl')
            for r in read(DATA / 'prepared' / name)] + read(DATA / 'improved/benchmark_rows.jsonl')


def extract_row(row):
    return {'url': row['url'], 'label': {'phish': 'phishing', 'benign': 'legitimate'}.get(row['label']),
            'language': row['lang'], 'text': text_from_html(row['html'] or '')[:150000] if row['lang'] == 'en' else '',
            'date': str(row['date']), 'source': 'PhreshPhish', 'origin': 'new'}


def shard_rows(name):
    path = DATA / 'raw/phreshphish' / name
    files = json.loads((path.parent / 'pinned-files.json').read_text())
    entry = next(item for item in files if item['path'] == f'data/{name}')
    if sha(path) != entry['lfs']['oid']:
        raise ValueError('Publisher hash mismatch: ' + name)
    count = 0
    # Ordered map preserves alignment between extracted pages and source rows.
    with multiprocessing.get_context('fork').Pool(4) as workers:
        for batch in pq.ParquetFile(path).iter_batches(batch_size=32, columns=['url', 'label', 'lang', 'html', 'date']):
            for row in workers.map(extract_row, batch.to_pylist(), chunksize=1):
                count += 1
                if count % 500 == 0: print('Extracting', name, count, flush=True)
                yield dict(row, source_shard=name)


def exclude_previous(incoming, previous):
    domains, tokens = set(), set()
    reference = set()
    for row in previous:
        try:
            domains.add(url_info(row['url'])[1])
        except (ValueError, UnicodeError):
            continue
        for text in (row['text'], row['text'][:150000]):
            value = ' '.join(preprocess(text))
            tokens.add(value)
        # Deduplicate identical vectors to reduce memory without changing similarity.
        if value: reference.add(value)
    cleaned, audit = clean(incoming)
    drops = Counter(row['exclusion_reason'] for row in audit)
    candidates = []
    for row in cleaned:
        if row['domain'] in domains:
            drops['previous_domain'] += 1
        elif ' '.join(preprocess(row['text'])) in tokens:
            drops['previous_token_text'] += 1
        else:
            candidates.append(row)
    if not candidates:
        raise RuntimeError('No novel pages remain')
    print('After language/domain/copy filters:', len(candidates), 'novel pages; checking templates', flush=True)
    vec = HashingVectorizer(tokenizer=preprocess, token_pattern=None, lowercase=False,
                            ngram_range=(3, 5), n_features=2**20, alternate_sign=False)
    ref = vec.transform(sorted(reference))
    matrix = vec.transform([r['text'] for r in candidates])
    eligible = matrix.getnnz(axis=1) >= 10
    kept = []
    for start in range(0, len(candidates), 32):
        # HashingVectorizer already produces L2-normalized rows.
        scores = linear_kernel(matrix[start:start + 32], ref, dense_output=False).tocoo()
        similar = {start + int(i) for i, score in zip(scores.row, scores.data)
                   if eligible[start + int(i)] and score >= .90}
        kept.extend(candidates[i] for i in range(start, min(start + 32, len(candidates))) if i not in similar)
        drops['previous_near_template'] += len(similar)
    return kept, dict(drops)


def prepare(resume=False):
    if (OUT / 'protocol.json').exists():
        if not resume or (OUT / 'data_report.json').exists() or (OUT / 'model.json').exists():
            raise RuntimeError('Run already started; preserve it and choose a new run ID')
        protocol = json.loads((OUT / 'protocol.json').read_text())
        assert protocol['targets'] == TARGETS and protocol['configurations'] == CONFIGS
        assert protocol['previous_benchmark_sha256'] == sha(DATA / 'improved/benchmark.json')
    OUT.mkdir(parents=True, exist_ok=True)
    if not (OUT / 'protocol.json').exists(): save('protocol.json', {'created_at': datetime.now(timezone.utc).isoformat(), 'targets': TARGETS,
        'configurations': CONFIGS, 'threshold_grid': GRID.tolist(), 'training_shards': ['train-000.parquet', 'train-001.parquet', 'train-002.parquet'],
        'independent_test_shard': 'test-001.parquet', 'selection': 'Maximise grouped OOF recall subject to precision >=.90 and FPR <=.05; tie-break by AP then stronger regularization. Validation selects threshold under the same constraints.',
        'promotion': 'All three targets must hold on validation and independent benchmark; scores alone do not guarantee absence of over/underfitting.',
        'browser_text_cap': 150000, 'previous_benchmark_sha256': sha(DATA / 'improved/benchmark.json')})
    cache = OUT / 'source_training.jsonl'
    if resume and cache.exists():
        incoming = read(cache)
        counts = Counter(r['source_shard'] for r in incoming)
        files = json.loads((DATA / 'raw/phreshphish/pinned-files.json').read_text())
        for name in ('train-000.parquet', 'train-001.parquet', 'train-002.parquet'):
            path = DATA / 'raw/phreshphish' / name
            entry = next(item for item in files if item['path'] == f'data/{name}')
            assert sha(path) == entry['lfs']['oid']
            assert counts[name] == pq.ParquetFile(path).metadata.num_rows
        assert all(len(r['text']) <= 150000 for r in incoming)
        print('Reusing complete extraction cache:', len(incoming), 'rows', flush=True)
    else:
        incoming = [row for name in ('train-000.parquet', 'train-001.parquet', 'train-002.parquet') for row in shard_rows(name)]
        write_rows(cache, incoming)
    with threadpool_limits(limits=1):
        added, drops = exclude_previous(incoming, old_examples())
        print('After previous-template exclusion:', len(added), 'pages; grouping the expanded development data', flush=True)
        incoming_count = len(incoming); del incoming
        old_train = [dict(r, origin='old_train', retained_group='old:' + r['group_id']) for r in read(DATA / 'cleaned/train.jsonl')]
        for row in added: row['retained_group'] = 'new:' + row['group_id']
        combined, audit = clean(old_train + added)
        # Preserve links through copies removed in the first cleaning pass.
        # Re-cleaning just the survivors cannot reconstruct those bridges.
        for row in combined: row['group_id'] = row['retained_group']
        links = group_templates(combined)
    anchored = {r['group_id'] for r in combined if r['origin'] == 'old_train'}
    novel = [r for r in combined if r['group_id'] not in anchored]
    y = np.array([r['label'] == 'phishing' for r in novel])
    groups = [r['group_id'] for r in novel]
    best = None
    for seed in range(42, 142):
        fit, held = next(GroupShuffleSplit(n_splits=1, test_size=.20, random_state=seed).split(novel, y, groups))
        if len(set(y[fit])) < 2 or len(set(y[held])) < 2:
            continue
        loss = abs(len(held) / len(novel) - .20) + abs(float(y[held].mean()) - float(y.mean()))
        if best is None or loss < best[0]: best = (loss, seed, fit, held)
    if best is None: raise RuntimeError('Cannot create a two-class novel validation split')
    training = [r for r in combined if r['group_id'] in anchored] + [novel[int(i)] for i in best[2]]
    validation = [novel[int(i)] for i in best[3]]
    for key in ('domain', 'group_id', 'canonical_url', 'token_sha256'):
        assert not ({r[key] for r in training} & {r[key] for r in validation}), key
    write_rows(OUT / 'train.jsonl', training); write_rows(OUT / 'validation.jsonl', validation)
    save('data_report.json', {'incoming_training_records': incoming_count, 'novel_records': len(added),
        'exclusions': drops, 'merged_exclusions': dict(Counter(r['exclusion_reason'] for r in audit)), 'template_links': links,
        'template_grouping': 'Label-blind TF-IDF word 3-5 grams, minimum DF 2, top 200000 features, sublinear TF, L2, cosine >=.90. Near-template grouping is heuristic.',
        'split_seed': best[1], 'cross_split_overlap': 0,
        'splits': {name: {'records': len(rows), 'labels': dict(Counter(r['label'] for r in rows)), 'sources': dict(Counter(r['source'] for r in rows))}
                   for name, rows in [('train', training), ('validation', validation)]},
        'input_hashes': {name: sha(DATA / 'raw/phreshphish' / name) for name in ('train-000.parquet', 'train-001.parquet', 'train-002.parquet')}})
    print(json.dumps(json.loads((OUT / 'data_report.json').read_text()), indent=2), flush=True)


def vectorizer(config):
    return TfidfVectorizer(tokenizer=preprocess, token_pattern=None, lowercase=False, ngram_range=(1, 2),
                          min_df=config['min_df'], max_df=.98, max_features=60000, sublinear_tf=True)


def select_threshold(y, p, eligible):
    grid = [{'threshold': float(t), **quality(y, p, eligible, t)} for t in GRID]
    feasible = [r for r in grid if r['phishing_precision'] >= .90 and r['false_positive_rate'] <= .05]
    if feasible:
        return max(feasible, key=lambda r: (r['phishing_recall'], r['phishing_f1'], r['threshold'])), grid, True
    # This fallback may not meet the requested operating targets.
    return max(grid, key=lambda r: (r['phishing_f1'], -r['false_positive_rate'])), grid, False


def targets_met(result):
    return result['phishing_precision'] >= .90 and result['phishing_recall'] >= .80 and result['false_positive_rate'] <= .05


def train():
    if (OUT / 'model.json').exists(): raise RuntimeError('Model is already frozen')
    protocol = json.loads((OUT / 'protocol.json').read_text())
    assert protocol['configurations'] == CONFIGS and protocol['targets'] == TARGETS
    rows = read(OUT / 'train.jsonl'); validation = read(OUT / 'validation.jsonl')
    texts = [r['text'] for r in rows]; y = np.array([r['label'] == 'phishing' for r in rows], dtype=int)
    groups = [r['group_id'] for r in rows]
    splits = list(StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42).split(texts, y, groups))
    results = []
    with threadpool_limits(limits=1):
        for config in CONFIGS:
            p = np.zeros(len(rows)); eligible = np.zeros(len(rows), dtype=bool); fit_scores = []; held_scores = []
            for fit, held in splits:
                vec = vectorizer(config); x = vec.fit_transform([texts[i] for i in fit]); xh = vec.transform([texts[i] for i in held])
                clf = LogisticRegression(C=config['C'], class_weight='balanced', solver='liblinear', max_iter=1000, random_state=42).fit(x, y[fit])
                p[held] = clf.predict_proba(xh)[:, 1]; eligible[held] = xh.getnnz(axis=1) >= 2
                fit_scores.append(quality(y[fit], clf.predict_proba(x)[:, 1], x.getnnz(axis=1) >= 2))
                held_scores.append(quality(y[held], p[held], eligible[held]))
            selected, _, feasible = select_threshold(y, p, eligible)
            result = {'config': config, 'oof_operating_point': selected, 'precision_fpr_feasible': feasible,
                      'oof_average_precision': float(average_precision_score(y, p)), 'fold_training': fit_scores, 'fold_held_out': held_scores,
                      'training_cv_f1_gap': float(np.mean([r['phishing_f1'] for r in fit_scores]) - np.mean([r['phishing_f1'] for r in held_scores]))}
            results.append(result); print(json.dumps({k: v for k, v in result.items() if not k.startswith('fold_')}), flush=True)
        feasible = [r for r in results if r['precision_fpr_feasible']]
        winner = max(feasible or results, key=lambda r: (r['oof_operating_point']['phishing_recall'] if feasible else r['oof_operating_point']['phishing_f1'], r['oof_average_precision'], -r['config']['C']))
        config = winner['config']; vec = vectorizer(config); x = vec.fit_transform(texts)
        clf = LogisticRegression(C=config['C'], class_weight='balanced', solver='liblinear', max_iter=1000, random_state=42).fit(x, y)
        xv = vec.transform([r['text'] for r in validation]); yv = np.array([r['label'] == 'phishing' for r in validation], dtype=int)
        pv = clf.predict_proba(xv)[:, 1]; ev = xv.getnnz(axis=1) >= 2
        point, grid, feasible = select_threshold(yv, pv, ev)
        model = export_model(vec, clf, config, point['threshold']); model['training_documents'] = len(rows)
        save('model.json', model)
        write_rows(OUT / 'validation_predictions.jsonl', [dict(url=r['url'], actual_label=r['label'], model_score=float(p), eligible=bool(e)) for r, p, e in zip(validation, pv, ev)])
        save('selection.json', {'configurations': results, 'selected_configuration': config, 'validation_selected': point,
            'validation_threshold_grid': grid, 'validation_targets_met': targets_met(point), 'training_fit': quality(y, clf.predict_proba(x)[:, 1], x.getnnz(axis=1) >= 2, point['threshold']),
            'input_hashes': {name: sha(OUT / f'{name}.jsonl') for name in ('train', 'validation')}, 'model_sha256': sha(OUT / 'model.json'),
            'independent_test_read': False, 'limitations': ['Regularization and grouped CV reduce risk but cannot prove absence of overfitting or underfitting.', 'Convenience sample and unverified source labels; precision depends on phishing prevalence.']})
        save('environment.json', {'python': platform.python_version(), 'scikit_learn': sklearn.__version__, 'numpy': np.__version__, 'pyarrow': __import__('pyarrow').__version__,
            'source_sha256': {name: sha(Path(__file__).parent / name) for name in ('run_recall_experiment.py', 'preprocess.py', 'prepare_data.py', 'download_data.py', 'improve_model.py')}})
        print('VALIDATION', json.dumps(point), 'targets_met', targets_met(point), flush=True)


def evaluate():
    if (OUT / 'benchmark.json').exists(): raise RuntimeError('Benchmark consumed; do not tune and rerun')
    selection = json.loads((OUT / 'selection.json').read_text()); model = json.loads((OUT / 'model.json').read_text())
    assert selection['model_sha256'] == sha(OUT / 'model.json')
    # Both previous evaluations and every downloaded training page are protected,
    # including new pages that were excluded from fitting.
    reference = old_examples() + read(OUT / 'source_training.jsonl')
    with threadpool_limits(limits=1): rows, drops = exclude_previous(list(shard_rows('test-001.parquet')), reference)
    y = np.array([r['label'] == 'phishing' for r in rows], dtype=int)
    if len(set(y)) != 2: raise RuntimeError('Independent benchmark lacks both classes')
    predictions = [predict_exported(model, r['text']) for r in rows]
    p = np.array([s for s, _ in predictions]); eligible = np.array([k >= 2 for _, k in predictions])
    result = quality(y, p, eligible, model['warning_threshold'])
    previous_model_path = DATA / 'improved/model.json'
    previous_model = json.loads(previous_model_path.read_text())
    previous = [predict_exported(previous_model, r['text']) for r in rows]
    previous_quality = quality(y, np.array([s for s, _ in previous]), np.array([k >= 2 for _, k in previous]), previous_model['warning_threshold'])
    statuses = ['inconclusive' if k < 2 else 'phishing' if s >= model['warning_threshold'] else 'no_phishing_detected' if s <= model['clear_threshold'] else 'inconclusive' for s, k in predictions]
    write_rows(OUT / 'benchmark_rows.jsonl', rows)
    write_rows(OUT / 'benchmark_predictions.jsonl', [dict(url=r['url'], actual_label=r['label'], model_score=float(s), known_features=k, status=status) for r, (s, k), status in zip(rows, predictions, statuses)])
    result.update(model_sha256=sha(OUT / 'model.json'), shard_sha256=sha(DATA / 'raw/phreshphish/test-001.parquet'),
        domains=len({r['domain'] for r in rows}), counts=dict(Counter(r['label'] for r in rows)), exclusions=drops, statuses=dict(Counter(statuses)), targets_met=targets_met(result),
        validation_targets_met=selection['validation_targets_met'], content_only=True,
        previous_model_sha256=sha(previous_model_path), previous_model_same_benchmark=previous_quality,
        status_by_actual_label={label: dict(Counter(s for r, s in zip(rows, statuses) if r['label'] == label)) for label in ('phishing', 'legitimate')},
        limitations=['Single English shard, grouped exclusion is heuristic; correlated domains and nonrepresentative prevalence.', 'Known-URL lookup excluded; this does not measure combined system performance.'])
    save('benchmark.json', result); print('INDEPENDENT BENCHMARK', json.dumps(result, indent=2), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(); parser.add_argument('stage', choices=('prepare', 'train', 'evaluate'))
    parser.add_argument('--resume', action='store_true', help='Resume interrupted preparation only; cannot replace a completed model or benchmark')
    args = parser.parse_args()
    if args.stage == 'prepare': prepare(args.resume)
    elif args.resume: parser.error('--resume is only valid for prepare')
    else: globals()[args.stage]()
