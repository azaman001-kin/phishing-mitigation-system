"""Compare PHP inference with frozen validation or benchmark predictions."""
import json
import hashlib
import pathlib
import subprocess
import sys
import argparse

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'ml/src'))
from preprocess import preprocess

data = ROOT / 'ml/data'
parser = argparse.ArgumentParser()
parser.add_argument('--run-dir', type=pathlib.Path, default=data / 'improved')
parser.add_argument('--benchmark', action='store_true')
args = parser.parse_args()
run = args.run_dir.resolve()
split = 'benchmark' if args.benchmark else 'validation'
rows_path = run / 'benchmark_rows.jsonl' if args.benchmark else (data / 'cleaned/validation.jsonl' if run == (data / 'improved').resolve() else run / 'validation.jsonl')
rows = [json.loads(line) for line in rows_path.open()]
expected = [json.loads(line) for line in (run / f'{split}_predictions.jsonl').open()]
php = ROOT / 'ml/.runtime/php-8.4.26/sapi/cli/php'
model = run / 'model.json'
actual = []
batch = []
characters = 0

def predict_batch(texts):
    proc = subprocess.run([str(php), '-d', 'display_errors=stderr', str(ROOT / 'ml/tests/php_predict.php'), str(model)],
                          input=json.dumps(texts), text=True, capture_output=True)
    if proc.returncode:
        raise RuntimeError(f'PHP parity runner failed: {proc.stderr[-2000:]}')
    return json.loads(proc.stdout)

for row in rows:
    if batch and (len(batch) >= 100 or characters + len(row['text']) > 1_000_000):
        actual.extend(predict_batch(batch)); batch = []; characters = 0
    batch.append(row if 'page_context' in row else row['text']); characters += len(row['text'])
if batch: actual.extend(predict_batch(batch))
assert len(actual) == len(expected) == len(rows)
deltas = []
for row, want, got in zip(rows, expected, actual):
    assert row['url'] == want['url']
    assert got['tokens'] == preprocess(row['text']), row['url']
    delta = abs(want['model_score'] - got['prediction']['phishing_score'])
    assert delta < 1e-10, (row['url'], delta)
    eligible = want['known_features'] >= 2 if args.benchmark else want['eligible']
    assert eligible == (not got['prediction']['insufficient_evidence']), (row['url'], want, got['prediction'], row.get('page_context'))
    deltas.append(delta)
report = {'records': len(rows), 'maximum_score_difference': max(deltas), 'token_and_evidence_parity': True, 'model_sha256': hashlib.sha256(model.read_bytes()).hexdigest()}
(run / ('php_benchmark_parity.json' if args.benchmark else 'php_parity.json')).write_text(json.dumps(report, indent=2) + '\n')
print(f'PHP/sklearn {split} parity passed:', report)
