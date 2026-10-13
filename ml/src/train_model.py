"""Train and evaluate the legacy Naive Bayes candidate.

Write results to ml/data/artifacts without replacing the deployed model.
"""
import hashlib
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
from sklearn.metrics import average_precision_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score

from preprocess import preprocess

DATA = Path(__file__).resolve().parents[1] / "data"


def train(rows):
    counts = {label: Counter() for label in ("phishing", "legitimate")}
    documents = Counter()
    for row in rows:
        counts[row["label"]].update(preprocess(row["text"]))
        documents[row["label"]] += 1
    if not all(documents[c] for c in counts):
        raise ValueError("Training requires both classes")
    vocabulary = set().union(*counts.values())
    return {
        "counts": {c: dict(sorted(words.items())) for c, words in counts.items()},
        "class_totals": {c: sum(words.values()) for c, words in counts.items()},
        "vocab_size": len(vocabulary),
        "priors": {c: documents[c] / len(rows) for c in counts},
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sample_count": len(rows),
    }


def predict(model, text):
    tokens = preprocess(text)
    frequencies = Counter(tokens)
    scores = {}
    for label in ("phishing", "legitimate"):
        denom = model["class_totals"][label] + model["vocab_size"]
        scores[label] = math.log(model["priors"][label]) + sum(
            n * math.log((model["counts"][label].get(token, 0) + 1) / denom)
            for token, n in frequencies.items())
    label = "phishing" if scores["phishing"] > scores["legitimate"] else "legitimate"
    # Match PHP: score unseen words with zero count and round confidence first.
    confidence = round(1 / (1 + math.exp(-abs(scores["phishing"] - scores["legitimate"]))), 4)
    probability = confidence if label == "phishing" else 1 - confidence
    return label, confidence, probability, len(tokens)


def metrics(labels, predicted):
    y = np.array([label == "phishing" for label in labels], dtype=int)
    p = np.asarray(predicted, dtype=int)
    precision, recall, f1, _ = precision_recall_fscore_support(y, p, average="binary", zero_division=0)
    tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
    return {"records": len(y), "accuracy": float(np.mean(y == p)) if len(y) else None,
            "phishing_precision": float(precision), "phishing_recall": float(recall),
            "phishing_f1": float(f1), "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
            "confusion": {"true_positive": int(tp), "false_positive": int(fp), "true_negative": int(tn), "false_negative": int(fn)}}


def warnings(predictions, threshold):
    return [label == "phishing" and confidence >= threshold for label, confidence, _, _ in predictions]


def evaluate(rows, predictions, threshold):
    labels = [r["label"] for r in rows]
    raw = metrics(labels, [p[0] == "phishing" for p in predictions])
    y = [label == "phishing" for label in labels]
    probabilities = [p[2] for p in predictions]
    raw["roc_auc_rounded_scores"] = float(roc_auc_score(y, probabilities))
    raw["average_precision_rounded_scores"] = float(average_precision_score(y, probabilities))
    eligible = [i for i, p in enumerate(predictions) if p[3] >= 20]
    covered = [rows[i]["label"] for i in eligible]
    current_warnings = warnings(predictions, threshold)
    policy = metrics(labels, [current_warnings[i] and predictions[i][3] >= 20 for i in range(len(rows))])
    policy["note"] = "Warning vs no warning; inconclusive pages count as no warning, not as safe classifications."
    return {"raw_classifier": raw, "warning_threshold_without_short_page_gate": metrics(labels, current_warnings),
            "api_policy_with_20_token_gate": policy, "coverage": {"classified": len(eligible), "inconclusive": len(rows) - len(eligible), "fraction_classified": len(eligible) / len(rows), "inconclusive_labels": dict(Counter(rows[i]["label"] for i, p in enumerate(predictions) if p[3] < 20))},
            "classified_pages_only": metrics(covered, [current_warnings[i] for i in eligible]),
            "by_source": {source: metrics([r["label"] for r in rows if r["source"] == source], [current_warnings[i] and predictions[i][3] >= 20 for i, r in enumerate(rows) if r["source"] == source]) for source in sorted({r["source"] for r in rows})}}


def main():
    parts = {name: [json.loads(line) for line in (DATA / f"cleaned/{name}.jsonl").open()] for name in ("train", "validation", "test")}
    output = DATA / "artifacts"
    output.mkdir(exist_ok=True)
    model = train(parts["train"])
    validation = [predict(model, r["text"]) for r in parts["validation"]]
    grid = []
    for threshold in (.50, .60, .70, .80, .90, .95, .99, .999, 1.):
        result = metrics([r["label"] for r in parts["validation"]], [warning and p[3] >= 20 for warning, p in zip(warnings(validation, threshold), validation)])
        grid.append({"threshold": threshold, **result})
    best = max(grid, key=lambda r: (r["phishing_f1"], r["phishing_precision"], -r["threshold"]))
    threshold = best["threshold"]
    # Fixed model and threshold before accessing test predictions.
    model_file = output / "model.candidate.json"
    model_file.write_text(json.dumps(model, ensure_ascii=False, separators=(",", ":")) + "\n")
    test = [predict(model, r["text"]) for r in parts["test"]]
    report = {
        "algorithm": "Laplace-smoothed Multinomial Naive Bayes, matching existing PHP scoring including unseen-token handling",
        "candidate_model": str(model_file.relative_to(DATA)), "training_documents": model["sample_count"], "vocabulary_size": model["vocab_size"],
        "class_totals": model["class_totals"], "priors": model["priors"],
        "threshold_selection": "Maximize phishing F1 on validation with existing 20-token gate; ties prefer precision, then lower threshold",
        "selected_threshold": threshold, "validation_threshold_grid": grid,
        "validation_selected": evaluate(parts["validation"], validation, threshold),
        "test_selected": evaluate(parts["test"], test, threshold),
        "test_existing_070_threshold": evaluate(parts["test"], test, .70),
        "split_report_sha256": hashlib.sha256((DATA / "cleaned/report.json").read_bytes()).hexdigest(),
        "candidate_sha256": hashlib.sha256(model_file.read_bytes()).hexdigest(),
        "limitations": ["Python/PHP tokenizer and prediction parity still require PHP runtime verification before deployment.", "Naive Bayes confidence is not a calibrated probability of site safety; token repetition can saturate scores.", "Test set is a grouped English convenience sample, not independent future browsing traffic.", "Performance here excludes URL lookup: downloaded feeds may overlap examples and cannot be used for an independent lookup evaluation.", "Current API calls below-threshold phishing predictions safe, and short pages inconclusive; UI and policy require review.", "Candidate only: backend model and extension unchanged."]}
    (output / "evaluation.json").write_text(json.dumps(report, indent=2) + "\n")
    with (output / "test_predictions.jsonl").open("w") as out:
        for row, p in zip(parts["test"], test):
            out.write(json.dumps({"url": row["url"], "source": row["source"], "actual_label": row["label"], "predicted_label": p[0], "confidence": p[1], "token_count": p[3], "api_status": "inconclusive" if p[3] < 20 else "phishing" if p[0] == "phishing" and p[1] >= threshold else "safe"}) + "\n")
    print(json.dumps({"training_documents": model["sample_count"], "vocabulary_size": model["vocab_size"], "selected_threshold": threshold, "test": report["test_selected"]}, indent=2))


if __name__ == "__main__":
    main()
