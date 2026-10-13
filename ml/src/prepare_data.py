"""Clean downloaded content and make reproducible grouped evaluation splits.

No network access. Inputs are immutable; rejected records remain in an audit.
"""
import hashlib
import json
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import numpy as np
import tldextract
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import linear_kernel
from sklearn.model_selection import GroupShuffleSplit

from preprocess import preprocess

DATA = Path(__file__).resolve().parents[1] / "data"
OUT = DATA / "cleaned"
LABELS = {"phishing", "legitimate"}
EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def url_info(url):
    value = str(url or "").strip()
    if not value:
        raise ValueError("missing_url")
    if "://" not in value:
        value = "https://" + value
    parsed = urlsplit(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("invalid_url")
    host = parsed.hostname.lower().encode("idna").decode("ascii").rstrip(".")
    port = parsed.port
    # Keep query strings: different query parameters can select different pages.
    authority = f"[{host}]" if ":" in host else host
    if port and (parsed.scheme.lower(), port) not in {("http", 80), ("https", 443)}:
        authority += f":{port}"
    canonical = urlunsplit((parsed.scheme.lower(), authority, parsed.path or "/", parsed.query, ""))
    extracted = EXTRACT(host)
    domain = extracted.top_domain_under_public_suffix or host
    return canonical, domain


class Groups:
    def __init__(self, n):
        self.parent = list(range(n))

    def find(self, i):
        while self.parent[i] != i:
            self.parent[i] = self.parent[self.parent[i]]
            i = self.parent[i]
        return i

    def union(self, a, b):
        a, b = self.find(a), self.find(b)
        if a != b:
            self.parent[max(a, b)] = min(a, b)


def write_rows(path, rows):
    with path.open("w") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")


def clean(rows):
    valid, audit = [], []
    for original in rows:
        row = dict(original)
        reason = None
        if row.get("label") not in LABELS:
            reason = "invalid_label"
        # PhreshPhish starter was explicitly restricted to English at download.
        language = row.get("language", "en" if row.get("source") == "PhreshPhish" else None)
        if not reason and language != "en":
            reason = "non_english_or_unknown_language"
        try:
            canonical, domain = url_info(row.get("url"))
        except (ValueError, UnicodeError):
            canonical = domain = None
            reason = reason or "invalid_url"
        text = unicodedata.normalize("NFC", str(row.get("text") or ""))
        text = "".join(c if not unicodedata.category(c).startswith("C") or c.isspace() else " " for c in text)
        text = " ".join(text.split())
        tokens = preprocess(text) if not reason else []
        if not reason and not tokens:
            reason = "no_usable_tokens"
        row.update(text=text, canonical_url=canonical, domain=domain, language=language,
                   token_count=len(tokens), text_sha256=digest(text),
                   token_sha256=digest(" ".join(tokens)))
        if reason:
            audit.append(dict(row, exclusion_reason=reason))
        else:
            valid.append(row)
    conflicts = set()
    for key in ("canonical_url", "token_sha256"):
        labels = defaultdict(set)
        for row in valid:
            labels[row[key]].add(row["label"])
        conflicts.update((key, value) for value, classes in labels.items() if len(classes) > 1)
    eligible = []
    for row in valid:
        if any((key, row[key]) in conflicts for key in ("canonical_url", "token_sha256")):
            audit.append(dict(row, exclusion_reason="conflicting_labels"))
        else:
            eligible.append(row)

    # Link domains before removing copies so duplicates cannot bridge splits.
    groups = Groups(len(eligible))
    seen = {key: {} for key in ("domain", "canonical_url", "token_sha256")}
    kept = []
    for i, row in enumerate(eligible):
        duplicate = False
        for key, index in seen.items():
            value = row[key]
            if value in index:
                groups.union(i, index[value])
                duplicate |= key != "domain"
            else:
                index[value] = i
        if duplicate:
            audit.append(dict(row, exclusion_reason="duplicate_url_or_tokens"))
        else:
            kept.append(i)
    result = []
    for i in kept:
        row = eligible[i]
        row["group_id"] = f"domain-copy-{groups.find(i)}"
        result.append(row)
    return result, audit


def group_templates(rows):
    groups = Groups(len(rows))
    seen = {}
    for i, row in enumerate(rows):
        if row["group_id"] in seen:
            groups.union(i, seen[row["group_id"]])
        else:
            seen[row["group_id"]] = i
    # Use label-blind similarity for split grouping, not classifier features.
    corpus = [" ".join(preprocess(row["text"])) for row in rows]
    vectorizer = TfidfVectorizer(ngram_range=(3, 5), min_df=2, max_features=200_000,
                                 lowercase=False, token_pattern=r"\S+", sublinear_tf=True)
    matrix = vectorizer.fit_transform(corpus)
    usable = np.asarray(matrix.getnnz(axis=1)).ravel() >= 10
    links = 0
    for start in range(0, len(rows), 128):
        # Normalized TF-IDF dot products give cosine similarity without extra copies.
        scores = linear_kernel(matrix[start:start + 128], matrix, dense_output=False).tocoo()
        for offset, j, score in zip(scores.row, scores.col, scores.data):
            i = start + int(offset)
            if i < j and usable[i] and usable[j] and score >= 0.90:
                groups.union(i, int(j))
                links += 1
    for i, row in enumerate(rows):
        row["group_id"] = f"group-{groups.find(i)}"
    return links


def split_rows(rows):
    labels = np.array([r["label"] for r in rows])
    sources = np.array([r["source"] for r in rows])
    groups = np.array([r["group_id"] for r in rows])
    indices = np.arange(len(rows))
    best = None
    # Choose split sizes/strata, never prediction scores. Entire connected
    # domain/template groups move together, so ratios are approximate.
    for seed in range(42, 142):
        train, held = next(GroupShuffleSplit(n_splits=1, test_size=.30, random_state=seed).split(indices, labels, groups))
        val_local, test_local = next(GroupShuffleSplit(n_splits=1, test_size=.50, random_state=seed).split(held, labels[held], groups[held]))
        parts = (train, held[val_local], held[test_local])
        if any(len(set(labels[p])) < 2 for p in parts):
            continue
        loss = 0.
        for part, target in zip(parts, (.70, .15, .15)):
            loss += abs(len(part) / len(rows) - target)
            for label in sorted(LABELS):
                loss += abs(np.sum(labels[part] == label) / np.sum(labels == label) - target)
            for source in sorted(set(sources)):
                loss += abs(np.sum(sources[part] == source) / np.sum(sources == source) - target)
        if best is None or loss < best[0]:
            best = (loss, seed, parts)
    if best is None:
        raise ValueError("Cannot produce valid grouped splits")
    parts = {name: [rows[int(i)] for i in part] for name, part in zip(("train", "validation", "test"), best[2])}
    for key in ("domain", "group_id", "canonical_url", "token_sha256"):
        sets = [set(row[key] for row in part) for part in parts.values()]
        assert not (sets[0] & sets[1] or sets[0] & sets[2] or sets[1] & sets[2]), key
    return parts, best[1]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    paths = [DATA / "prepared/phreshphish_starter.jsonl", DATA / "prepared/zenodo_content.jsonl"]
    rows = [json.loads(line) for path in paths for line in path.open()]
    cleaned, audit = clean(rows)
    print("Cleaning:", len(rows), "→", len(cleaned), "records", flush=True)
    links = group_templates(cleaned)
    print("Template links:", links, flush=True)
    parts, seed = split_rows(cleaned)
    write_rows(OUT / "all.jsonl", cleaned)
    write_rows(OUT / "excluded.jsonl", audit)
    for name, part in parts.items():
        write_rows(OUT / f"{name}.jsonl", part)
    report = {
        "input_records": len(rows), "retained_records": len(cleaned),
        "exclusions": dict(Counter(r["exclusion_reason"] for r in audit)),
        "retained_labels": dict(Counter(r["label"] for r in cleaned)),
        "retained_sources": dict(Counter(r["source"] for r in cleaned)),
        "short_pages_under_20_tokens": dict(Counter(r["label"] for r in cleaned if r["token_count"] < 20)),
        "near_duplicate_links": links, "near_duplicate_cosine_threshold": .90,
        "groups": len(set(r["group_id"] for r in cleaned)),
        "largest_group_records": max(Counter(r["group_id"] for r in cleaned).values()),
        "split_seed": seed, "cross_split_domain_url_token_group_overlap": 0,
        "splits": {name: {"records": len(part), "labels": dict(Counter(r["label"] for r in part)), "sources": dict(Counter(r["source"] for r in part))} for name, part in parts.items()},
        "input_sha256": {str(p.relative_to(DATA)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
        "limitations": ["English-only convenience sample, not representative of real browsing prevalence.", "Source labels retained, not independently verified. Conflicts quarantined, not relabelled.", "Static extracted text may differ from browser innerText.", "Heuristic template grouping cannot guarantee absence of all related templates.", "Dates are preserved but this split is grouped, not chronological.", "Short pages retained for honest coverage evaluation.", "Known-phishing URL feeds are excluded from model training and scoring."]}
    (OUT / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
