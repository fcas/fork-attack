"""Fetches the last 30 runs of each fork's Semgrep workflow.

One-off check used to confirm that every fork had a successful scan in the
study's window. Reads (repository, workflow id, name, state) lines from
/tmp/semgrep_jobs.txt and writes /tmp/semgrep_runs_all.json; needs GITHUB_OWNER
and the gh CLI.
"""
import os
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

OWNER = os.environ["GITHUB_OWNER"]

jobs = []
with open('/tmp/semgrep_jobs.txt') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t')
        if len(parts) != 4:
            continue
        jobs.append(tuple(parts))

def fetch(job):
    repo, wfid, name, state = job
    try:
        out = subprocess.run(
            ['gh', 'api', f'repos/{OWNER}/{repo}/actions/workflows/{wfid}/runs?per_page=30',
             '--jq', '[.workflow_runs[] | {status, conclusion, created_at, html_url, id}]'],
            capture_output=True, text=True, timeout=30
        )
        txt = out.stdout.strip()
        runs = json.loads(txt) if txt else []
    except Exception:
        runs = []
    return {'repo': repo, 'wf_id': wfid, 'runs': runs}

results = []
with ThreadPoolExecutor(max_workers=10) as ex:
    futs = [ex.submit(fetch, j) for j in jobs]
    for i, fut in enumerate(as_completed(futs)):
        results.append(fut.result())
        if (i + 1) % 100 == 0:
            print(f'{i+1}/{len(jobs)}')

with open('/tmp/semgrep_runs_all.json', 'w') as f:
    json.dump(results, f)
print('done', len(results))
