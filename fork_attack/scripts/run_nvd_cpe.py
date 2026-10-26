"""Completes the NVD data of the 2026-08-15 extraction, reusing an earlier fetch.

Fetches from the NVD API only the CVEs in the graph that are absent from
data/2026-08-07/nvd_cpes.json and merges both into
data/2026-08-15/nvd_cpes.json.
"""
import json
import logging
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
os.chdir(REPO_ROOT)
os.environ.setdefault("ARANGO_USERNAME", "root")
os.environ.setdefault("ARANGO_PASSWORD", "openSesame")

from fork_attack.knowledge_extraction import nvd_cpe

logger = logging.getLogger("run_nvd_cpe")
logging.basicConfig(level=logging.INFO)

all_ids = nvd_cpe.get_cve_ids()
print(f"total CVEs in graph: {len(all_ids)}")

cache_path = "data/2026-08-07/nvd_cpes.json"
with open(cache_path) as f:
    cached = json.load(f)
cached_by_id = {c["cve_id"]: c for c in cached}
print(f"cached from 2026-08-07: {len(cached_by_id)}")

missing = [cid for cid in all_ids if cid not in cached_by_id]
print(f"need to fetch: {len(missing)}")

output_file = "data/2026-08-15/nvd_cpes.json"

if missing:
    # Reuse fetch_and_save_cpes' internals by monkeypatching get_cve_ids to
    # return only the missing ids, writing to a temp file, then merge.
    tmp_file = "data/2026-08-15/nvd_cpes_new.json"
    nvd_cpe.get_cve_ids = lambda: missing
    nvd_cpe.fetch_and_save_cpes(output_file=tmp_file)
    with open(tmp_file) as f:
        new_results = json.load(f)
else:
    new_results = []

merged = list(cached_by_id.values()) + new_results
# keep only CVEs actually in today's graph
merged = [c for c in merged if c["cve_id"] in set(all_ids)]

os.makedirs("data/2026-08-15", exist_ok=True)
with open(output_file, "w", encoding="utf-8") as f:
    json.dump(merged, f, ensure_ascii=False, indent=4)

print(f"final merged file: {len(merged)} CVEs -> {output_file}")
