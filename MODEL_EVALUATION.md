# Model evaluation — 13 October 2026

**The active classifier is L2-regularized logistic regression with TF-IDF text and 28 URL/DOM features.** It meets the stated targets on validation and the independent benchmark and passes PHP/API/Chromium checks. The original methodology used Naive Bayes; that implementation remains a baseline. The implemented algorithm change must be reflected in the project methodology. Older extension clients that omit structure information receive inconclusive content results.

| Evidence | Precision | Warning recall | Legitimate false-warning rate |
|---|---:|---:|---:|
| Grouped out-of-fold training estimate | 90.6% | 89.3% | 3.8% |
| Validation: 504 pages | 91.3% | 87.8% | 2.9% |
| Independent benchmark: 2,210 pages | 92.9% | 84.5% | 3.1% |
| Agreed goals | ≥90% | ≥80% | ≤5% |

The benchmark contains 710 phishing and 1,500 legitimate pages across 2,176 domains. The URL feed lookup is excluded from these numbers. Both warning thresholds and models were frozen before the test shard was read.

## Comparison on the same independent pages

| Frozen model | Precision | Warning recall | Legitimate false-warning rate | Correct warnings | False warnings |
|---|---:|---:|---:|---:|---:|
| Original active text model | 81.4% | 46.8% | 5.1% | 332 | 76 |
| Previous offline candidate | 91.9% | 53.0% | 2.2% | 376 | 33 |
| Same-data text-only ablation | 92.3% | 76.3% | 3.0% | 542 | 45 |
| New URL/text/DOM model | 92.9% | 84.5% | 3.1% | 600 | 46 |

The augmented model catches **268 more phishing pages with 30 fewer false warnings** than the original active model. Compared with the text-only model trained on identical pages, it catches **58 more phishing pages with one additional false warning**. Its average precision is 0.9578, versus 0.9335 for the same-data ablation, supporting an improvement beyond just the operating threshold.

## What inconclusive means now

The new model warns on 646 pages, reports no phishing detected on 1,231, and leaves **333 (15.1%) inconclusive**. Among phishing pages: 600 warned, 83 inconclusive, and 27 low-score results. Among legitimate pages: 46 warned, 250 inconclusive, and 1,204 low-score results.

Making every inconclusive page a warning would give about **96.2% recall, 69.8% precision and 19.7% false warnings**. It would fail the agreed precision and false-warning goals. The extra evidence improves the decisions; it does not justify forcing every remaining uncertain case into a binary result.

Precision is correct phishing warnings divided by all warnings; recall is warned phishing pages divided by all phishing pages; false-warning rate is warned legitimate pages divided by all legitimate pages. Inconclusive phishing pages count as missed warnings. Accuracy/negative-warning counts do not imply that inconclusive pages are safe.

## Activation and remaining risks

The selected configuration is C=3 and numeric block scale=0.25. Warning threshold is 0.575; clear threshold is 0.15; two known word/ngram features and valid version-1 DOM context are required. Full-training F1 is 97.7%; the mean training/CV F1 gap at threshold .5 is 7.66 percentage points. Strong training fit alone does not establish readiness.

The active artifact is `phishing-mitigation-system/backend/training/model/context-20261013-normalized.json`, selected by `backend/config/config.php`. The earlier `improved.json` and all completed experiments are preserved. Feed refreshes update lookup data and do not replace the model. `PHISHING_MODEL_PATH` remains available for explicit local override/rollback.

PHP parity passed all 504 validation pages and all 2,210 benchmark pages. Maximum score differences were 1.67e-15 and 1.08e-14. The corrected artifact also passed 23 HTTP checks and actual Chromium MV3 checks, including early known-URL warnings and same-text form-action rescanning. A live request confirmed `tfidf_context_logistic`; missing context remained inconclusive and a URL miss remained pending.

**A concrete remaining failure:** the live model warned on a synthetic short benign shop page with zero form/link/script counts (score 0.851). That challenge case is recorded in `readiness.json`. Minimal benign pages and legitimate login/SSO flows need additional hard-negative and live-browser validation; the archive metrics do not promise the same false-warning rate across all page types.

Benchmark phishing prevalence is 32.1%. Precision changes when phishing is rarer, even if recall and false-warning rate stayed constant. The chosen goals are passed for this sample; representative browsing and fresh time-separated campaigns remain necessary to establish deployment precision. This is a research prototype with measured improvements, not a production safety certification.

## Data used

Training: 7,105 pages (2,045 phishing; 5,060 legitimate), 6,371 domains. Validation: 504 pages (131 phishing; 373 legitimate), 498 domains. There is zero domain, canonical-URL, token-copy or group overlap across these splits. 2,520 additional pages survived the earlier-data exclusion before splitting; 3,325 earlier examples without matching HTML/context were omitted. Consequently total training size is smaller than the preceding mixed-source experiment, while its retained PhreshPhish portion gains new pages.

The independent shard has 5,759 raw pages. 1,178 non-English pages are excluded; subsequent filtering excludes empty text, label conflicts, duplicate copies, earlier domains and earlier templates. The retained 2,210 pages are an English static archive sample, not the whole shard or a live traffic evaluation.

This experiment adds 28 bounded URL/DOM features to the word TF-IDF classifier, plus pages from a new pinned training shard. Model selection targets precision ≥90%, phishing warning recall ≥80%, and legitimate false-warning rate ≤5%. Intermediate scores remain inconclusive. The independent benchmark excludes the known-URL lookup.

## What changed

The extension checks known URLs at document start, then sends visible text and a versioned structure summary after the DOM is ready. The summary contains counts of forms, inputs, password/hidden inputs, links, iframes and scripts, plus external/insecure/empty form actions and external links. It never reads input values or submits forms. Generic URL features include lengths, digit/hyphen/dot counts, path depth, encoding, IP/user-info/punycode indicators and a fixed keyword list; full domains are not categorical model features.

Changing a form action, input type, or link can now trigger a scan even when the text is unchanged. Known-URL matches continue to bypass the content model. Missing or malformed context cannot clear a page under the new algorithm. Two recognized text features are still required; empty, unsupported-language and unrecognized pages are not solved by forcing a binary decision.

Archived URLs are stripped of ASCII whitespace and receive an HTTPS scheme when missing, before computing URL features and form origins. Browser HTTP(S) URLs are unchanged. PHP parity caught this normalization problem in the first fit; that fit is preserved as superseded. The final run reuses the same validation pages while repairing the input format (58 training and 10 validation rows), with unchanged labels, text, groups, configurations and selection rules. The independent benchmark remained unread throughout the repair.

The exported artifact is one L2-regularized logistic classifier: normalized word features plus bounded numeric URL/DOM features. Python trains it; PHP performs inference. Numeric feature coefficients include their declared block scaling, so inference needs no Python runtime or fitted scaler. Scores remain uncalibrated suspicion scores.

## Evaluation method

The final run is `ml/data/runs/context-20261013-normalized/`. The completed `improved` and `recall-20261012` experiments remain preserved. Raw research downloads come from the pinned PhreshPhish revision `eabec4b7a66324b79cc8a0ad856d1731dc26fe1a`; sizes and SHA-256 match the publisher's metadata. No listed phishing websites were visited.

Training adds `train-003.parquet` to the available earlier PhreshPhish training pages. Earlier training text is reused from the cache with raw row-order, URL, language and date alignment checks. Corresponding archived HTML supplies structure counts. Earlier training examples without matching HTML/context are omitted. Previously used validation/test/benchmark domains and copied or near-identical text remain excluded from new training.

Domains, duplicate bridges, retained earlier training groups and near-template links stay together in both grouped CV and the new validation split. Template detection uses fixed nonnegative hashing of word 3–5 grams, first 4,000 preprocessed tokens, cosine ≥0.90 and at least ten nonzero features. This is a bounded heuristic and differs from the earlier full-text TF-IDF grouping; it cannot prove campaign independence.

Six configurations (C=0.1/1/3, numeric block scale=0.25/1) use three-fold grouped training CV. Vocabulary/IDF are fitted within each fold. Selection maximizes out-of-fold recall subject to precision ≥90% and FPR ≤5%; ties use average precision then stronger regularization. A predeclared validation threshold grid (.05–.95, step .025) freezes the warning threshold. The clear threshold remains .15.

A text-only C=3 ablation uses exactly the same training/validation pages and vocabulary, with its own validation-selected threshold. This separates the effect of additional data from the effect of structure features, though it is a fixed baseline rather than an independently optimized text-only search.

After all models and thresholds are frozen, `test-002.parquet` is read once and filtered against earlier exposed pages plus this run's source training pages. Active text, previous candidate, text-only ablation and augmented model are compared on the same retained pages. Inconclusive phishing pages count as missed warnings in recall; they are never counted as safe predictions.

## Practical limits

These are English, nonempty, static archived pages with source-provided labels. The C HTML parser does not execute JavaScript or CSS; malformed HTML recovery and visibility can differ from Chromium. Counts from script-created forms, cross-origin frames, shadow DOM and JS-only submission paths may differ or be absent. The language, collection, time and deployment differences remain material.

Validation/CV/independent benchmark are distinct evidence. Regularization, group separation and a fresh benchmark reduce overfitting risk; a training/CV gap still matters and no result proves the absence of overfitting or underfitting. Precision depends on phishing prevalence, so benchmark precision is not a promise for normal browsing. Neither URL feeds nor this shard establish end-to-end production accuracy. The overlay remains advisory rather than a pre-network block or credential-submission interceptor.

## Reproduction and checks

```bash
ml/.venv/bin/python ml/src/run_context_experiment.py prepare-normalized --run-dir ml/data/runs/context-20261013-normalized
ml/.venv/bin/python ml/src/run_context_experiment.py train --run-dir ml/data/runs/context-20261013-normalized
ml/.venv/bin/python ml/tests/test_inference_parity.py --run-dir ml/data/runs/context-20261013-normalized
ml/.venv/bin/python ml/src/run_context_experiment.py evaluate --run-dir ml/data/runs/context-20261013-normalized
ml/.venv/bin/python ml/tests/test_inference_parity.py --run-dir ml/data/runs/context-20261013-normalized --benchmark
ml/.venv/bin/python ml/tests/test_page_features.py
ml/.venv/bin/python ml/tests/test_api.py --model ml/data/runs/context-20261013-normalized/model.json
PHISHING_TEST_MODEL="$PWD/ml/data/runs/context-20261013-normalized/model.json" node ml/tests/test_browser.js
```

The completed run is frozen. These commands describe its stages; they are not permission to tune against its consumed benchmark or replace it. Use a new run ID, pinned training inputs and untouched benchmark for a later experiment. Preparation can reuse its extraction cache while incomplete; model export and benchmark access are guarded against repetition.

Runtime tests cover URL-first behavior, tab/navigation isolation, Unicode text parity, context validation, missing-context abstention, credential-value avoidance, early Chromium warnings and form-action-only rescanning. Frozen validation/benchmark parity checks compare actual PHP inference to the model predictions.

## Earlier experiments and baseline

The original bundled Naive Bayes starter contains six sample documents. A later
Naive Bayes candidate was trained on 4,684 cleaned documents; the starter alone
does not represent the baseline evaluation.

On an earlier shared 588-page benchmark, the trained Naive Bayes baseline
achieved 77.7% warning precision, 40.7% warning recall and 7.6% legitimate false
warnings. The first text logistic regression version achieved 86.1%, 40.3% and
4.2%, respectively. The measured gain was fewer false warnings, not improved
recall. Evidence policies also differed, so this was not an algorithm-only
comparison. Raw evidence remains under `ml/data/artifacts/` and
`ml/data/improved/`.

A subsequent text-only recall experiment, stored under
`ml/data/runs/recall-20261012/`, compared models on 2,291 pages. Precision improved
from 83.9% to 93.4%, recall from 43.5% to 50.3%, and false-warning rate from 4.4%
to 1.9%. It did not meet the 80% recall goal and remained an offline candidate.

The current experiment uses a separate benchmark. Differences between these
experiments cannot be attributed solely to switching algorithms: training data,
features and evidence policies also changed. The same-data text-only comparison
above provides clearer evidence for the added URL/DOM features. Poor baseline
performance does not establish overfitting as its cause.
