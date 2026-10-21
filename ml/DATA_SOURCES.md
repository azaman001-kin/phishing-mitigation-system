# Data sources and preparation

## Content datasets

- **PhreshPhish:** https://huggingface.co/datasets/phreshphish/phreshphish
  Paper: https://arxiv.org/abs/2507.10854. Recorded as CC-BY-4.0 with an
  anti-phishing research restriction in the dataset card. The active experiment
  uses revision `eabec4b7a66324b79cc8a0ad856d1731dc26fe1a`; shard sizes and SHA-256
  hashes are checked against publisher metadata. Source `phish` labels map to
  `phishing`; `benign` maps to `legitimate`.
- **I Kadek Agus Ariesta Putra, Phishing Website Dataset (2023):**
  https://doi.org/10.5281/zenodo.8041387. Recorded as CC-BY-4.0. Earlier text
  experiments used the `features.text` field from the class CSVs. This source is
  not part of the active model's matched HTML/text/URL training set.

The starter downloader selects the first 1,000 distinct nonempty English
PhreshPhish examples per class in training-shard order, shuffled with seed 42.
This is a convenience sample. Later experiments expand it with additional pinned
training shards. Downloaded content is parsed offline; listed websites are not
visited, and archived scripts are not executed.

Downloads and generated artifacts live under `ml/data/`, which Git ignores.
The download manifest records locations, retrieval times, sizes, hashes, counts
and failures. Source URLs, labels, language and available collection dates are
retained for audit. Frozen runs also record their environment and source hashes.

## Active model preparation

The active run is `ml/data/runs/context-20261013-normalized/`. It uses matched
English PhreshPhish text, archived HTML and URLs, including training shard 003.
Earlier examples without matching structure information are omitted.

Cleaning normalizes Unicode and whitespace, excludes unusable content and
conflicting labels, and removes duplicate URLs/token copies. Domains and copies
are connected before splitting so related examples stay together. Public-suffix
grouping uses tldextract's offline snapshot, including private suffixes.

For this experiment, near-template grouping uses fixed hashing of word 3–5 grams
from up to 4,000 preprocessed tokens, cosine similarity at least 0.90 and at least
ten nonzero features. Earlier experiments used a different TF-IDF grouping
method. Both are heuristics, not proof of independent phishing campaigns.

The active run has 7,105 training pages and 504 validation pages. Vocabulary and
IDF are learned inside each grouped training CV fold. Six logistic regression
configurations compare C=0.1/1/3 and structure-feature scales of 0.25/1. Validation
selects the warning threshold before final benchmark evaluation.

Archived HTML supplies form/input/link/script counts and related structure
features. Static extraction cannot reproduce all browser CSS, JavaScript or
frame behaviour. URL normalization adds a scheme where missing and strips ASCII
edge whitespace before feature extraction. Two recognized text features and
valid structure are required at inference; the old 20-token gate is not active.

Previously exposed evaluation domains, copies and templates are excluded from
new training. After freezing the model, official test shard 002 supplies the
2,210-page benchmark after filtering. Earlier experiments consumed test shards
000 and 001. These completed benchmarks must not be reused as untouched tests
for further tuning. See [MODEL_EVALUATION.md](../MODEL_EVALUATION.md) for counts,
selection rules, comparisons and limitations.

## Known-phishing URL snapshots

- **OpenPhish Community Feed:** https://www.openphish.com/phishing_feeds.html.
  The downloader uses the public text feed. Consult provider terms before
  redistribution. The academic archive requires separate approval and is not
  included: https://www.openphish.com/academic_use.html.
- **PhishTank:** https://phishtank.net/developer_info.php. The downloader attempts
  the public compressed verified-online JSON feed. Access failures are recorded;
  no application key is bundled.

Snapshots are timestamped lists of reported URLs, not copies of websites or an
exhaustive list of phishing. Matching normalizes scheme/host/default port while
preserving path case, query, fragment and userinfo. A match does not block every
page on the same domain. A miss is unknown and proceeds to content analysis.

The lookup is separate from training and excluded from the reported classifier
metrics. Feed predictions and lookup misses are not treated as verified labels.
The runtime rejects snapshots older than 48 hours. Refreshing feeds preserves
original retrieval dates and does not replace the model.

## User mistake reports

Reports from the extension's "Report a mistake" controls are stored by the
backend in `phishing-mitigation-system/backend/data/feedback/reports.jsonl`,
with the text and structure counts the model scored, the verdict and the model
hash. They are unverified claims from whoever used the extension and can
contain personal page text. `ml/src/review_feedback.py` records each review in
`ml/data/feedback/reviews.json` and exports only confirmed reports with
captured evidence, as `source: user_feedback` rows. Such rows are never added
to an existing frozen run, never used as evaluation data, and need language,
duplicate and earlier-benchmark exclusion in the next run's preparation.

## Reproduction and artifact requirements

Create a Python environment and install the dependencies from the repository root:

```bash
python -m venv ml/.venv
ml/.venv/bin/python -m pip install -r ml/requirements.txt
```

`ml/src/download_data.py` downloads the initial research inputs. It does not by
itself reproduce the completed sequence of experiments. The context experiment
also requires the pinned raw shards, earlier run artifacts and extraction caches
referenced by its preparation stages. These inputs are not included in Git.
The stage commands and frozen-run details are recorded in
[MODEL_EVALUATION.md](../MODEL_EVALUATION.md).

Completed preparation/training/evaluation stages refuse to overwrite frozen
artifacts. Reproducing the recorded run requires its original inputs. A new
scientific experiment requires a new run directory and a genuinely untouched
benchmark, with explicit changes to the pinned input protocol; changing the
folder name alone does not provide a fresh test set.

The active runtime artifact is
`phishing-mitigation-system/backend/training/model/context-20261013-normalized.json`.
It matches the evaluated run's `model.json`. Runtime configuration selects it,
or accepts an explicit `PHISHING_MODEL_PATH` override. The context training script
does not deploy automatically. `export_runtime.py` exports the earlier
`improved.json` text model and URL lookup, not the active context model.

For a demonstration on another machine, provide the evaluated model separately
and verify its SHA-256 against the evaluation record. Provide or refresh URL
snapshots, and install the required PHP environment. A Git clone without these
artifacts is source code, not a complete runnable demonstration package.

Earlier baseline and text-model scripts remain for research traceability:
`train_model.py` trains the legacy Naive Bayes candidate; `improve_model.py`
selects earlier regularized text models; `run_recall_experiment.py` records the
later text-only recall experiment. Their historical policies and scores should
not be presented as the active model's method or results.
