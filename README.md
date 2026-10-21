# Phishing mitigation system

A final-year research prototype combining a browser extension, a PHP classifier
and a separate lookup against reported phishing URLs. Python prepares data and
trains the model; PHP performs inference without Python at request time.

The active algorithm is **L2-regularized logistic regression**, using TF-IDF text
and 28 URL/page-structure features. Naive Bayes remains a legacy baseline. The
implemented algorithm differs from the original Naive Bayes methodology and
should be documented accordingly.

## How it works

1. The extension checks the URL against local PhishTank/OpenPhish snapshots at
   document start. A match produces a warning with provider attribution.
2. For unmatched URLs, the extension sends up to 150,000 characters of visible
   text and structure counts once the DOM is ready. The structure collector
   does not read entered form values.
3. One classifier returns a suspicion score. Scores at or above 0.575 warn;
   scores at or below 0.15 report no phishing detected. Intermediate scores,
   fewer than two recognized text features, or missing structure are inconclusive.
4. Backend failures appear as scan unavailable. MySQL scan logging is optional.

A missing URL-list entry or a low model score does not prove safety. Warnings
are advisory; they do not intercept the initial page request or form submissions.
The extension has been verified in Chromium. Other browsers require testing.

## Explaining results and reporting mistakes

Every content verdict includes its exact reasons. The model is linear, so the
baseline, the word contributions and the URL/page-structure contributions add
up to the score's log-odds. The warning's **Why?** button and the popup turn
the largest ones into plain sentences ("Looks genuine: uses HTTPS; has 13
links"). Known-URL warnings name the reporting provider instead, because
content was not scored.

**Report a mistake** (on the warning) and the popup's correction buttons save
the page address, visible text, structure counts, verdict and model hash to
`phishing-mitigation-system/backend/data/feedback/reports.jsonl` through
`api/report.php`. The file is ignored by Git and may contain personal page
text. Override its location with `PHISHING_FEEDBACK_PATH`.

After a successful report the browser remembers the decision for that site
(origin) in extension storage: "actually safe" hides the content-model warning
and "actually phishing" shows a warning on later visits. The popup keeps the
model's own verdict beside the decision and offers **Undo my decision**. A
reported-phishing URL listing always overrides a "safe" decision. Decisions
affect only that browser, never the model or other users.

A report is a claim, not a label, and nothing retrains automatically. Review
reports with:

```bash
ml/.venv/bin/python ml/src/review_feedback.py list
ml/.venv/bin/python ml/src/review_feedback.py show ID
ml/.venv/bin/python ml/src/review_feedback.py confirm ID --note "checked manually"
ml/.venv/bin/python ml/src/review_feedback.py export ml/data/feedback/confirmed-YYYYMMDD.jsonl
```

Exported rows are candidates for a new experiment run; they must pass the
usual cleaning, grouping and exclusion rules and be measured on an untouched
benchmark before any model replaces the active one.

## Local setup

Run commands from this repository root. Use PHP 8.1+ with mbstring; PDO/MySQL is
needed for optional logging. No Composer dependencies are required.

The active model is configured at
`phishing-mitigation-system/backend/training/model/context-20261013-normalized.json`.
Model artifacts, feed snapshots, Python environments and the local PHP runtime
are ignored by Git. **A fresh clone alone cannot run the active classifier.**
Provide the evaluated model artifact at that path, or set `PHISHING_MODEL_PATH`
to its location. See [data and reproduction](ml/DATA_SOURCES.md) for the training
workflow and artifact requirements.

Start the backend:

```bash
php -S 127.0.0.1:8088 -t phishing-mitigation-system/backend
```

On the existing Linux development machine, the local PHP binary is
`ml/.runtime/php-8.4.26/sapi/cli/php`. A user service named
`phishing-backend.service` is configured there; check its status before starting
another server on port 8088. That service is not installed by cloning this repo.

In Chrome, open `chrome://extensions`, enable Developer mode and load unpacked
`phishing-mitigation-system/extension`. Reload the extension after source changes.
Its backend endpoint is `http://127.0.0.1:8088/api/classify.php`.

For scan history, import `phishing-mitigation-system/database/schema.sql` into
MySQL and edit `phishing-mitigation-system/backend/config/config.php` with local
database credentials. Classification continues if logging is unavailable.

## Google Chrome, Windows and other computers

The extension is standard Manifest V3 and runs in Google Chrome, Chromium, Edge
and Brave on Windows, macOS and Linux (Chrome 102+). Load it with
`chrome://extensions` → Developer mode → **Load unpacked**. It always calls
`http://127.0.0.1:8088`, so the backend must run on the same computer.

Start the backend on any system with PHP 8.1+:

```bash
scripts/start-backend.bat        # Windows (double-click); finds Laragon or php.exe on PATH
sh scripts/start-backend.sh      # Linux/macOS
php scripts/start-backend.php --check   # checks only
```

The launcher checks PHP, enables `mbstring` when a plain Windows PHP zip leaves
it off, verifies the model hash and URL-snapshot age, and then serves port 8088.
Set `PHISHING_PHP` to a specific `php`/`php.exe` if needed.

A Git clone lacks the model and URL snapshot. To move a working copy to another
computer, build a bundle on this machine and copy the zip:

```bash
python3 scripts/package_bundle.py    # writes dist/phishing-mitigation-bundle-<time>.zip
```

The bundle verifies the model against its evaluation record, includes the URL
snapshot (usable for 48 hours from its date; refresh feeds first), excludes
saved mistake reports, and contains `HOW-TO-RUN.txt`. Managed school or work
computers may block Developer-mode extensions.

## URL feed maintenance

With the ML dependencies installed, refresh snapshots using:

```bash
ml/.venv/bin/python ml/src/refresh_feeds.py
```

This contacts feed providers, not listed phishing websites. Both downloads must
validate before publishing. Old snapshots are retained, and exporting does not
reset their original dates. Snapshots older than 48 hours are excluded from
lookup use; content analysis remains available. Refreshing feeds does not
replace the classifier.

On the existing development machine, `phishing-feed-refresh.timer` schedules
refreshes every six hours, with failed refreshes retried after 15 minutes.
Inspect it using `systemctl --user list-timers`; inspect refresh logs using
`journalctl --user -u phishing-feed-refresh.service`.

## Evaluation

On a 2,210-page English static-archive benchmark, the active model achieved
**92.9% warning precision, 84.5% warning recall and 3.1% legitimate false
warnings**. There were 333 inconclusive results. These measurements exclude the
URL lookup and do not establish equivalent performance in everyday browsing.

[MODEL_EVALUATION.md](MODEL_EVALUATION.md) documents the method, comparisons,
missed detections, false warnings, limitations and reproduction stages.
[ml/DATA_SOURCES.md](ml/DATA_SOURCES.md) documents provenance and preparation.

## Verification

The following commands use the existing local environment and generated run
artifacts. HTTP tests use temporary localhost servers. Tests find PHP through
`PHISHING_PHP`, this repository's local build, or `php` on PATH. The browser
test needs Node 22+ and uses Google Chrome when installed, otherwise Chromium;
set `PHISHING_TEST_BROWSER` to choose another executable (for example
`C:\Program Files\Google\Chrome\Application\chrome.exe`).

```bash
PATH="$PWD/ml/.runtime/php-8.4.26/sapi/cli:$PATH" ml/.venv/bin/python ml/tests/test_parity.py
ml/.venv/bin/python ml/tests/test_data_pipeline.py
ml/.runtime/php-8.4.26/sapi/cli/php ml/tests/test_backend.php
ml/.venv/bin/python ml/tests/test_explanation.py
ml/.venv/bin/python ml/tests/test_feedback_review.py
node ml/tests/test_extension.js
node ml/tests/test_content.js
ml/.venv/bin/python ml/tests/test_feed_refresh.py
ml/.venv/bin/python ml/tests/test_page_features.py
ml/.venv/bin/python ml/tests/test_inference_parity.py --run-dir ml/data/runs/context-20261013-normalized
ml/.venv/bin/python ml/tests/test_inference_parity.py --run-dir ml/data/runs/context-20261013-normalized --benchmark
ml/.venv/bin/python ml/tests/test_api.py --model ml/data/runs/context-20261013-normalized/model.json
PHISHING_TEST_MODEL="$PWD/ml/data/runs/context-20261013-normalized/model.json" node ml/tests/test_browser.js
```
