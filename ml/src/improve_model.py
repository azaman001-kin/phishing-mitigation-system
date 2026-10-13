"""Select a regularized text model using grouped training cross-validation.

Choose the warning threshold on validation; reserve a fresh final benchmark.
"""
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.naive_bayes import ComplementNB
from threadpoolctl import threadpool_limits

from preprocess import preprocess
from train_model import metrics

DATA = Path(__file__).resolve().parents[1] / "data"
OUT = DATA / "improved"


def vectorizer():
    return TfidfVectorizer(tokenizer=preprocess, token_pattern=None, lowercase=False,
                           ngram_range=(1, 2), min_df=3, max_df=.98,
                           max_features=30_000, sublinear_tf=True, norm="l2")


def estimator(config):
    if config["algorithm"] == "tfidf_logistic":
        return LogisticRegression(C=config["C"], class_weight="balanced", solver="liblinear", max_iter=1000, random_state=42)
    return ComplementNB(alpha=config["alpha"])


def quality(y, prob, eligible, threshold=.5):
    labels = ["phishing" if v else "legitimate" for v in y]
    result = metrics(labels, (prob >= threshold) & eligible)
    result["average_precision"] = float(average_precision_score(y, prob))
    result["coverage"] = float(np.mean(eligible))
    return result


def export_model(vec, clf, config, warning_threshold):
    names = vec.get_feature_names_out()
    if config["algorithm"] == "tfidf_logistic":
        weights = clf.coef_[0]
        intercept = float(clf.intercept_[0])
    else:
        # sklearn ComplementNB default norm=False uses positive -log weights;
        # binary decision is the class-1 score minus the class-0 score.
        weights = clf.feature_log_prob_[1] - clf.feature_log_prob_[0]
        intercept = 0.
    return {"format_version": 2, "algorithm": config["algorithm"],
            "features": {name: [float(idf), float(weight)] for name, idf, weight in zip(names, vec.idf_, weights)},
            "intercept": intercept, "ngram_range": [1, 2], "sublinear_tf": True, "norm": "l2",
            "warning_threshold": float(warning_threshold), "clear_threshold": .15,
            "minimum_known_features": 2, "training_documents": None,
            "score_note": "Uncalibrated model score, not a probability that a site is safe",
            "training_configuration": config}


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    if (OUT / 'benchmark.json').exists():
        raise RuntimeError('This run has already been benchmarked. Preserve it and use a new run/benchmark for further experiments.')
    train = [json.loads(line) for line in (DATA / "cleaned/train.jsonl").open()]
    validation = [json.loads(line) for line in (DATA / "cleaned/validation.jsonl").open()]
    texts = [r["text"] for r in train]
    y = np.array([r["label"] == "phishing" for r in train], dtype=int)
    groups = [r["group_id"] for r in train]
    configs = [{"algorithm": "tfidf_logistic", "C": c} for c in (.1, 1., 3.)] + [{"algorithm": "tfidf_complement_nb", "alpha": a} for a in (1., 5.)]
    splits = list(StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42).split(texts, y, groups))
    hashes = {name: hashlib.sha256((DATA / f"cleaned/{name}.jsonl").read_bytes()).hexdigest() for name in ("train", "validation")}
    results = []
    if '--reuse-cv' in sys.argv:
        previous = json.loads((OUT / 'selection.json').read_text())
        if previous['input_hashes'] != hashes or [r['config'] for r in previous['configs']] != configs:
            raise ValueError('Cached CV inputs/configurations differ')
        results = previous['configs']
    with threadpool_limits(limits=1):
        for config in ([] if results else configs):
            folds = []
            oof = np.zeros(len(train))
            eligible = np.zeros(len(train), dtype=bool)
            for fit, held in splits:
                vec = vectorizer()
                x_fit = vec.fit_transform([texts[i] for i in fit])
                x_held = vec.transform([texts[i] for i in held])
                clf = estimator(config).fit(x_fit, y[fit])
                prob = clf.predict_proba(x_held)[:, 1]
                oof[held] = prob
                eligible[held] = x_held.getnnz(axis=1) >= 2
                fitting = quality(y[fit], clf.predict_proba(x_fit)[:, 1], x_fit.getnnz(axis=1) >= 2)
                held_score = quality(y[held], prob, eligible[held])
                folds.append({"train": fitting, "held_out": held_score})
            result = {"config": config, "folds": folds, "out_of_fold": quality(y, oof, eligible),
                      "mean_training_f1": float(np.mean([f["train"]["phishing_f1"] for f in folds])),
                      "mean_held_out_f1": float(np.mean([f["held_out"]["phishing_f1"] for f in folds]))}
            result["training_cv_f1_gap"] = result["mean_training_f1"] - result["mean_held_out_f1"]
            results.append(result)
            print(config, "OOF AP", round(result["out_of_fold"]["average_precision"], 4), "train/CV F1 gap", round(result["training_cv_f1_gap"], 4), flush=True)
        # Prefer ranking quality on grouped held-out training folds, never test.
        best_ap = max(r["out_of_fold"]["average_precision"] for r in results)
        competitive = [r for r in results if r["out_of_fold"]["average_precision"] >= best_ap - .015]
        winner = min(competitive, key=lambda r: (r["training_cv_f1_gap"], -r["out_of_fold"]["average_precision"]))
        config = winner["config"]
        vec = vectorizer()
        x = vec.fit_transform(texts)
        clf = estimator(config).fit(x, y)
        xv = vec.transform([r["text"] for r in validation])
        yv = np.array([r["label"] == "phishing" for r in validation], dtype=int)
        pv = clf.predict_proba(xv)[:, 1]
        ev = xv.getnnz(axis=1) >= 2
        grid = [{"threshold": float(t), **quality(yv, pv, ev, t)} for t in np.arange(.20, .951, .025)]
        feasible = [r for r in grid if r["false_positive_rate"] <= .05]
        if not feasible:
            raise RuntimeError("No threshold meets the preselected 5% validation false-positive target; do not promote")
        chosen = max(feasible, key=lambda r: (r["phishing_recall"], r["phishing_f1"], r["threshold"]))
        model = export_model(vec, clf, config, chosen["threshold"])
        model["training_documents"] = len(train)
        (OUT / "model.json").write_text(json.dumps(model, ensure_ascii=False, separators=(",", ":")) + "\n")
        # Persist frozen validation predictions for inspection without test tuning.
        with (OUT / "validation_predictions.jsonl").open("w") as out:
            for row, p, evidence in zip(validation, pv, ev):
                out.write(json.dumps({"url": row["url"], "actual_label": row["label"], "model_score": float(p), "eligible": bool(evidence)}) + "\n")
        report = {"selection_protocol": "Five configurations, 3-fold grouped CV on train only; among models within 0.015 AP of best, prefer the smallest training/CV F1 gap. Vocabulary/IDF fitted separately within each fold. The tolerance rule was refined after examining CV results, before the new benchmark was read.",
                  "threshold_protocol": "Predeclared 0.20..0.95 grid in 0.025 steps; maximize validation recall subject to false-positive rate <=5%. Minimum 2 known features. Middle scores abstain; low-score clear threshold fixed at 0.15.",
                  "configs": results, "selected_configuration": config, "validation_threshold_grid": grid, "validation_selected": chosen,
                  "training_fit": quality(y, clf.predict_proba(x)[:, 1], x.getnnz(axis=1) >= 2, chosen["threshold"]),
                  "features": len(vec.vocabulary_), "model_sha256": hashlib.sha256((OUT / "model.json").read_bytes()).hexdigest(),
                  "input_hashes": {name: hashlib.sha256((DATA / f"cleaned/{name}.jsonl").read_bytes()).hexdigest() for name in ("train", "validation")},
                  "old_test_used": False, "new_benchmark_evaluated": False,
                  "limitations": ["Grouped CV estimates generalization, not a guarantee against overfitting or underfitting.", "Dataset label errors and collection/language bias remain possible.", "Validation false-positive target is a sample estimate, not a production guarantee.", "Scores are not calibrated probabilities."]}
        (OUT / "selection.json").write_text(json.dumps(report, indent=2) + "\n")
        print(json.dumps({"selected": config, "validation": chosen, "features": len(vec.vocabulary_)}, indent=2))


if __name__ == "__main__":
    main()
