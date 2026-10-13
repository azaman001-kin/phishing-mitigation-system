"""Download one pinned official test shard; do not inspect or tune on it here."""
import json
from download_data import download, ROOT

if __name__ == "__main__":
    revision = json.loads((ROOT / "raw/phreshphish/repository.json").read_text())["sha"]
    files = json.loads((ROOT / "raw/phreshphish/pinned-files.json").read_text())
    item = next(f for f in files if f["path"] == "data/test-000.parquet")
    download(f"https://huggingface.co/datasets/phreshphish/phreshphish/resolve/{revision}/{item['path']}", "raw/phreshphish/test-000.parquet", item["size"])
