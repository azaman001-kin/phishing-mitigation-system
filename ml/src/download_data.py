"""Download research data without visiting any listed phishing websites.

Run from the repository root: ml/.venv/bin/python ml/src/download_data.py
Raw downloads and provenance are stored in ml/data/ (ignored by Git).
This does not train or replace the deployed model.
"""
import csv
import hashlib
import json
import random
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

import pyarrow.parquet as pq
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parents[1] / "data"
MANIFEST = ROOT / "manifest.json"
ROOT.mkdir(parents=True, exist_ok=True)
manifest = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {"downloads": {}, "errors": {}}


def save_manifest():
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n")


def download(url, relative, expected_size=None, checksum=None):
    path = ROOT / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    key = str(relative)
    if path.exists() and key in manifest["downloads"]:
        old = manifest["downloads"][key]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest == old["sha256"] and (expected_size is None or path.stat().st_size == expected_size):
            print(f"Already verified: {relative}", flush=True)
            return path
    partial = path.with_suffix(path.suffix + ".part")
    for attempt in range(3):
        try:
            print(f"Downloading: {relative}", flush=True)
            subprocess.run([
                "curl", "--fail", "--location", "--silent", "--show-error",
                "--connect-timeout", "20", "--max-time", "300",
                "--speed-limit", "1024", "--speed-time", "30",
                "--continue-at", "-", "--user-agent",
                "FinalYearPhishingMitigationResearch/1.0", "--output", str(partial), url,
            ], check=True)
            sha = hashlib.sha256()
            md5 = hashlib.md5()
            with partial.open("rb") as inp:
                while chunk := inp.read(1024 * 1024):
                    sha.update(chunk)
                    md5.update(chunk)
            size = partial.stat().st_size
            if not size or (expected_size is not None and size != expected_size):
                raise ValueError(f"Unexpected size: {size}, expected {expected_size}")
            if checksum and checksum != "md5:" + md5.hexdigest():
                raise ValueError("Publisher checksum mismatch")
            partial.replace(path)
            manifest["downloads"][key] = {"url": url, "downloaded_at": datetime.now(timezone.utc).isoformat(), "bytes": size, "sha256": sha.hexdigest(), "publisher_checksum": checksum}
            manifest["errors"].pop(key, None)
            save_manifest()
            print(f"Verified: {relative} ({size:,} bytes)", flush=True)
            return path
        except Exception as exc:
            if attempt == 2:
                manifest["errors"][key] = str(exc)
                save_manifest()
                raise
            time.sleep(2)


def text_from_html(html):
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style", "noscript", "template", "head"]):
        tag.decompose()
    for tag in soup.select("[hidden], [aria-hidden='true']"):
        tag.decompose()
    # Static approximation of innerText; does not execute JS or calculate CSS.
    return " ".join((soup.body or soup).get_text(" ", strip=True).split())


def phreshphish():
    info = download("https://huggingface.co/api/datasets/phreshphish/phreshphish", "raw/phreshphish/repository.json")
    revision = json.loads(info.read_text())["sha"]
    tree = download(f"https://huggingface.co/api/datasets/phreshphish/phreshphish/tree/{revision}/data?limit=1000", "raw/phreshphish/pinned-files.json")
    download(f"https://huggingface.co/datasets/phreshphish/phreshphish/resolve/{revision}/README.md", "raw/phreshphish/README.md")
    selected = {"phishing": [], "legitimate": []}
    seen = set()
    for item in sorted(json.loads(tree.read_text()), key=lambda x: x["path"]):
        if not item["path"].startswith("data/train-"):
            continue
        filename = item["path"].split("/")[-1]
        path = download(f"https://huggingface.co/datasets/phreshphish/phreshphish/resolve/{revision}/{item['path']}", f"raw/phreshphish/{filename}", item["size"])
        if hashlib.sha256(path.read_bytes()).hexdigest() != item["lfs"]["oid"]:
            raise ValueError("PhreshPhish publisher SHA256 mismatch")
        parquet = pq.ParquetFile(path)
        print(f"Reading {filename}: {parquet.metadata.num_rows:,} rows", flush=True)
        for batch in parquet.iter_batches(batch_size=128, columns=["url", "label", "html", "date", "lang", "sha256"]):
            for row in batch.to_pylist():
                label = {"phish": "phishing", "benign": "legitimate"}.get(row["label"])
                if label is None or len(selected[label]) >= 1000 or row["lang"] != "en":
                    continue
                text = text_from_html(row["html"] or "")
                digest = hashlib.sha256(text.encode()).hexdigest()
                if not text or digest in seen:
                    continue
                seen.add(digest)
                selected[label].append({"url": row["url"], "label": label, "text": text, "source": "PhreshPhish", "source_revision": revision, "source_split": "train", "source_sha256": row["sha256"], "date": str(row["date"]), "text_sha256": digest})
            if all(len(v) >= 1000 for v in selected.values()):
                break
        print("Collected:", {k: len(v) for k, v in selected.items()}, flush=True)
        if all(len(v) >= 1000 for v in selected.values()):
            break
    if not all(len(v) == 1000 for v in selected.values()):
        raise ValueError("Not enough usable examples")
    path = ROOT / "prepared/phreshphish_starter.jsonl"
    path.parent.mkdir(exist_ok=True)
    rows = selected["phishing"] + selected["legitimate"]
    random.Random(42).shuffle(rows)
    with path.open("w") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    manifest["phreshphish_starter"] = {"counts": {k: len(v) for k, v in selected.items()}, "selection": "First 1000 nonempty distinct English texts per class in train shard order, shuffled with seed 42; convenience sample, not representative", "file": str(path.relative_to(ROOT)), "revision": revision, "evaluation": "Not split for training/evaluation; group and deduplicate by domain/template before training. Official test split not downloaded."}
    save_manifest()


def zenodo():
    record = download("https://zenodo.org/api/records/8041387", "raw/zenodo/record-source.json")
    files = json.loads(record.read_text())["files"]
    csv.field_size_limit(100_000_000)
    counts = {}
    output = ROOT / "prepared/zenodo_content.jsonl"
    output.parent.mkdir(exist_ok=True)
    with output.open("w") as out:
        for name, label in [("phishing.csv", "phishing"), ("not-phishing.csv", "legitimate"), ("brands.csv", None)]:
            item = next(f for f in files if f["key"] == name)
            path = download(item["links"]["self"], f"raw/zenodo/{name}", item["size"], item["checksum"])
            if label is None:
                continue
            usable = total = 0
            with path.open(encoding="utf-8-sig", newline="") as inp:
                for row in csv.DictReader(inp):
                    total += 1
                    text = " ".join((row.get("features.text") or "").split())
                    if not text:
                        continue
                    usable += 1
                    out.write(json.dumps({"url": row.get("url"), "label": label, "text": text, "source": "Zenodo 8041387", "source_id": row.get("_id"), "date": row.get("scan_date"), "language": row.get("language"), "text_sha256": hashlib.sha256(text.encode()).hexdigest()}, ensure_ascii=False) + "\n")
            counts[label] = {"rows": total, "with_text": usable}
    manifest["zenodo_content"] = {"file": str(output.relative_to(ROOT)), "counts": counts, "doi": "10.5281/zenodo.8041387", "license": "CC-BY-4.0", "evaluation": "Raw extracted text; not cleaned, deduplicated, language-filtered or split."}
    save_manifest()


def feeds():
    url = "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    path = download(url, "raw/feeds/openphish.txt")
    urls = [line.strip() for line in path.read_text().splitlines() if line.strip()]
    if not urls or any(not u.startswith(("http://", "https://")) for u in urls):
        raise ValueError("Invalid OpenPhish feed")
    manifest["openphish"] = {"url_count": len(set(urls)), "terms": "https://www.openphish.com/terms_of_use.html", "academic_archive": "Not included; requires approved university-email application at https://www.openphish.com/academic_use.html"}
    save_manifest()
    try:
        path = download("https://data.phishtank.com/data/online-valid.json.bz2", "raw/feeds/phishtank.json.bz2")
        import bz2
        rows = json.loads(bz2.decompress(path.read_bytes()))
        if not isinstance(rows, list) or not rows or not all(isinstance(r, dict) and str(r.get("url", "")).startswith(("http://", "https://")) and r.get("verified") == "yes" for r in rows):
            raise ValueError("Invalid PhishTank feed")
        manifest["phishtank"] = {"record_count": len(rows), "documentation": "https://phishtank.net/developer_info.php"}
        save_manifest()
    except Exception as exc:
        print(f"PhishTank unavailable: {exc}", flush=True)


if __name__ == "__main__":
    for name, action in [("feeds", feeds), ("zenodo", zenodo), ("phreshphish", phreshphish)]:
        try:
            action()
            manifest["errors"].pop(name, None)
            save_manifest()
        except Exception as exc:
            manifest["errors"][name] = str(exc)
            save_manifest()
            print(f"FAILED {name}: {exc}", flush=True)
    print("Results saved in", ROOT, flush=True)
    print(json.dumps({k: v for k, v in manifest.items() if k != "downloads"}, indent=2), flush=True)
