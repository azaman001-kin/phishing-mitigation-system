"""PHP verdict explanations must equal an independent Python calculation and sum to each score.

Reads frozen validation rows; writes nothing into the run directory.
"""
import argparse
import json
import math
import pathlib
import subprocess
import sys
from collections import Counter

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'ml/src'))
from page_features import NAMES, features
from preprocess import preprocess
from runtime import php_command

parser = argparse.ArgumentParser()
parser.add_argument('--run-dir', type=pathlib.Path, default=ROOT / 'ml/data/runs/context-20261013-normalized')
parser.add_argument('--limit', type=int, default=None)
args = parser.parse_args()
model_path = args.run_dir / 'model.json'
model = json.loads(model_path.read_text())
rows = [json.loads(line) for line in (args.run_dir / 'validation.jsonl').open()][:args.limit]


def reference(row):
    tokens = preprocess(row['text'])
    counts = Counter(tokens)
    for a, b in zip(tokens, tokens[1:]):
        counts[f'{a} {b}'] += 1
    terms, norm = {}, 0.0
    for feature, n in counts.items():
        if feature in model['features']:
            idf, weight = model['features'][feature]
            value = (1 + math.log(n)) * idf
            norm += value * value
            terms[feature] = value * weight
    length = math.sqrt(norm) if norm > 0 else 1.0
    signals = {name: x * w for name, x, w in zip(NAMES, features(row['url'], row['page_context']), model['context_weights'])}
    baseline = model['intercept'] + signals.pop('context_available')
    items = [(f, t / length) for f, t in terms.items()] + [(n, t) for n, t in signals.items() if t != 0.0]
    up = sorted((i for i in items if i[1] > 0), key=lambda i: -i[1])[:6]
    down = sorted((i for i in items if i[1] < 0), key=lambda i: i[1])[:6]
    return baseline, sum(t / length for t in terms.values()), sum(signals.values()), up, down


php = php_command()
proc = subprocess.run([*php, '-d', 'display_errors=stderr', str(ROOT / 'ml/tests/php_predict.php'), str(model_path)],
                      input=json.dumps(rows), text=True, capture_output=True)
if proc.returncode:
    raise RuntimeError(proc.stderr[-2000:])
worst = 0.0
for row, got in zip(rows, json.loads(proc.stdout)):
    prediction = got['prediction']
    e = prediction['explanation']
    baseline, words, signals, up, down = reference(row)
    for want, have in [(baseline, e['baseline']), (words, e['words']), (signals, e['signals'])]:
        worst = max(worst, abs(want - have))
        assert abs(want - have) < 1e-9, (row['url'], want, have)
    for want, have in [(up, e['towards_phishing']), (down, e['towards_legitimate'])]:
        assert [str(n) for n, _ in want] == [i['name'] for i in have], (row['url'], want, have)
        assert all(abs(c - i['contribution']) < 1e-9 for (_, c), i in zip(want, have)), row['url']
    p = prediction['phishing_score']
    if 1e-12 < p < 1 - 1e-12:
        assert abs(e['baseline'] + e['words'] + e['signals'] - math.log(p / (1 - p))) < 1e-6, row['url']
print(f'Explanation parity passed on {len(rows)} validation pages: PHP matches Python and sums to each score (max difference {worst:.2e}).')
