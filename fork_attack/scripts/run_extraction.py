"""Downloads again the CodeQL and Dependabot alerts of the existing forks, without forking.

Runs estige.vulnerability_analysis() for every repository in settings.py, or
only for those given as arguments, then rebuilds the combined CSVs of today's
extraction from every per-repository dump on disk. Uses the gh CLI's token.

Usage:
    python fork_attack/scripts/run_extraction.py [repo ...]
"""
import os
import sys
from pathlib import Path

FORK_ATTACK_PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FORK_ATTACK_PKG))
os.chdir(FORK_ATTACK_PKG)

os.environ["GITHUB_TOKEN"] = os.popen("gh auth token").read().strip()

import estige
from settings import repositories
from datetime import date

repos = [url.replace("https://github.com/", "").split("/")[1] for url, _, _ in repositories]
if len(sys.argv) > 1:
    repos = sys.argv[1:]

print(f"extracting {len(repos)} repos")
for i, repo in enumerate(repos):
    try:
        estige.vulnerability_analysis(repo)
    except Exception as e:
        print(f"ERROR {repo}: {e}")
    if (i + 1) % 20 == 0:
        print(f"{i+1}/{len(repos)}")

extraction_date = date.today()
data_dir = f"../data/{extraction_date}"
os.makedirs(data_dir, exist_ok=True)

# Rebuild the combined CSVs from every per-repo JSON dump on disk, not just
# the ones processed in this invocation -- running a subset of repos (e.g.
# a single repo re-extraction) must never truncate the other repos' rows
# out of the aggregate file.
import glob
import json
import pandas as pd

def rebuild(suffix, out_name):
    frames = []
    for path in glob.glob(f"{data_dir}/*_{suffix}.json"):
        repo_name = os.path.basename(path)[: -len(f"_{suffix}.json")]
        with open(path) as f:
            data = json.load(f)
        if isinstance(data, list) and data:
            d = pd.json_normalize(data)
            d["repo_name"] = repo_name
            frames.append(d)
    if frames:
        pd.concat(frames, ignore_index=True, sort=False).to_csv(f"{data_dir}/{out_name}.csv")

rebuild("code_analysis", "code_analysis_result")
rebuild("dependabot_alerts", "dependabot_result")
print("done")
