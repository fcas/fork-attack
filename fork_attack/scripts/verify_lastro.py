"""Checks the provenance of the open alerts of the 2026-08-15 extraction against the local fork clones.

Lists the CodeQL alert files and Dependabot manifests that no longer exist in
the clones under FORKS_DIR ("lastro", Portuguese for backing, was the earlier
name of the provenance filter).
"""
import os
from pathlib import Path
import pandas as pd

DATA_DIR = str(Path(__file__).resolve().parents[2] / "data" / "2026-08-15")
FORKS_DIR = os.environ["FORKS_DIR"]

codeql = pd.read_csv(f"{DATA_DIR}/code_analysis_result.csv")
codeql_open = codeql[codeql["state"] == "open"]

dependabot = pd.read_csv(f"{DATA_DIR}/dependabot_result.csv", low_memory=False)
dependabot_open = dependabot[dependabot["state"] == "open"]

codeql_missing = []
codeql_checked = 0
for repo, group in codeql_open.groupby("repo_name"):
    repo_dir = os.path.join(FORKS_DIR, repo)
    if not os.path.isdir(repo_dir):
        continue
    for path in group["most_recent_instance.location.path"].dropna().unique():
        codeql_checked += 1
        full = os.path.join(repo_dir, path)
        if not os.path.isfile(full):
            codeql_missing.append((repo, path))

dependabot_missing = []
dependabot_checked = 0
for repo, group in dependabot_open.groupby("repo_name"):
    repo_dir = os.path.join(FORKS_DIR, repo)
    if not os.path.isdir(repo_dir):
        continue
    for path in group["dependency.manifest_path"].dropna().unique():
        dependabot_checked += 1
        full = os.path.join(repo_dir, path)
        if not os.path.isfile(full):
            dependabot_missing.append((repo, path))

print(f"codeql: checked {codeql_checked} unique (repo,path), missing {len(codeql_missing)}")
print(f"dependabot: checked {dependabot_checked} unique (repo,path), missing {len(dependabot_missing)}")

print("\n--- codeql missing (first 40) ---")
for r, p in codeql_missing[:40]:
    print(r, p)

print("\n--- dependabot missing (first 40) ---")
for r, p in dependabot_missing[:40]:
    print(r, p)
