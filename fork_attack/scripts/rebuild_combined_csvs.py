"""Rebuilds code_analysis_result.csv and dependabot_result.csv of the 2026-08-15 extraction from its per-repository JSON dumps."""
import json
import glob
import os
from pathlib import Path
import pandas as pd

DATA_DIR = str(Path(__file__).resolve().parents[2] / "data" / "2026-08-15")

code_analysis_frames = []
dependabot_frames = []

for path in glob.glob(f"{DATA_DIR}/*_code_analysis.json"):
    repo_name = os.path.basename(path)[: -len("_code_analysis.json")]
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, list) and data:
        d = pd.json_normalize(data)
        d["repo_name"] = repo_name
        code_analysis_frames.append(d)

for path in glob.glob(f"{DATA_DIR}/*_dependabot_alerts.json"):
    repo_name = os.path.basename(path)[: -len("_dependabot_alerts.json")]
    with open(path) as f:
        data = json.load(f)
    if isinstance(data, list) and data:
        d = pd.json_normalize(data)
        d["repo_name"] = repo_name
        dependabot_frames.append(d)

code_analysis_result = pd.concat(code_analysis_frames, ignore_index=True, sort=False)
dependabot_result = pd.concat(dependabot_frames, ignore_index=True, sort=False)

code_analysis_result.to_csv(f"{DATA_DIR}/code_analysis_result.csv")
dependabot_result.to_csv(f"{DATA_DIR}/dependabot_result.csv")

print("code_analysis_result rows:", len(code_analysis_result), "repos:", code_analysis_result["repo_name"].nunique())
print("dependabot_result rows:", len(dependabot_result), "repos:", dependabot_result["repo_name"].nunique())
