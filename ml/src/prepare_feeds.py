"""Validate and merge downloaded feed snapshots without visiting listed sites."""
import bz2
import hashlib
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from prepare_data import url_info

DATA = Path(__file__).resolve().parents[1] / "data"


def lookup_key(url):
    # Preserve routing details, including fragments used by single-page apps.
    canonical, _ = url_info(url)
    original = urlsplit(url)
    normalized = urlsplit(canonical)
    authority = normalized.netloc
    if "@" in original.netloc:
        authority = original.netloc.rsplit("@", 1)[0] + "@" + authority
    return urlunsplit((normalized.scheme, authority, normalized.path, normalized.query, original.fragment))


def main():
    output = DATA / "cleaned"
    output.mkdir(parents=True, exist_ok=True)
    paths = [DATA / "raw/feeds/phishtank.json.bz2", DATA / "raw/feeds/openphish.txt"]
    records = {}
    rejected = Counter()
    counts = Counter()
    tank = json.loads(bz2.decompress(paths[0].read_bytes()))
    source_rows = [("PhishTank", r) for r in tank] + [("OpenPhish", {"url": line.strip()}) for line in paths[1].read_text().splitlines() if line.strip()]
    for provider, row in source_rows:
        if provider == "PhishTank" and (row.get("verified") != "yes" or row.get("online") != "yes"):
            rejected["not_verified_online"] += 1
            continue
        value = row.get("url", "")
        try:
            if not value.startswith(("http://", "https://")):
                raise ValueError("invalid_scheme")
            key = lookup_key(value)
        except (ValueError, UnicodeError):
            rejected["invalid_url"] += 1
            continue
        counts[provider] += 1
        if key not in records:
            records[key] = {"url_key": key, "original_urls": [], "sources": [], "phishtank_ids": [], "label": "known_phishing", "targets": []}
        item = records[key]
        for field, value in [("original_urls", value), ("sources", provider), ("phishtank_ids", row.get("phish_id")), ("targets", row.get("target"))]:
            if value is not None and value not in item[field]:
                item[field].append(value)
    with (output / "known_phishing_urls.jsonl").open("w") as out:
        for key in sorted(records):
            out.write(json.dumps(records[key], ensure_ascii=False) + "\n")
    manifest = json.loads((DATA / "manifest.json").read_text())
    report = {"input_rows": len(source_rows), "accepted_by_source": dict(counts), "unique_url_keys": len(records), "duplicate_url_rows": sum(counts.values()) - len(records), "rejected": dict(rejected), "multi_source_urls": sum(len(r["sources"]) > 1 for r in records.values()),
              "input_sha256": {str(p.relative_to(DATA)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths},
              "snapshot_download_times": {str(p.relative_to(DATA)): manifest['downloads'][str(p.relative_to(DATA))]['downloaded_at'] for p in paths},
              "limitations": ["Provider snapshots, not evidence a URL is still active or still malicious today.", "Backend rejects snapshots older than 48 hours; freshness requires successful refreshes.", "Exact URL lookup: not domain-wide blocking, and absence means unknown.", "Not used as training data or to inflate content-model evaluation."]}
    (output / "feed_report.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
