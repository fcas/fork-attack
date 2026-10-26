"""Fetches the last 30 runs of each fork's CodeQL, Semgrep, Dependabot, and dependency-graph workflows.

One-off check used to confirm that every fork had a successful scan in the
study's window. Reads (repository, workflow id, name, state) lines from
/tmp/wf_jobs.txt and writes /tmp/wf_runs_range.json; needs GITHUB_OWNER and the
gh CLI.
"""
import os
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

OWNER = os.environ["GITHUB_OWNER"]

jobs = []
with open('/tmp/wf_jobs.txt') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t')
        if len(parts) != 4:
            continue
        repo, wfid, name, state = parts
        if name in ('Dependabot Updates', 'Dependency Graph', 'CodeQL', 'Semgrep'):
            jobs.append((repo, wfid, name, state))

def fetch(job):
    repo, wfid, name, state = job
    try:
        out = subprocess.run(
            ['gh', 'api', f'repos/{OWNER}/{repo}/actions/workflows/{wfid}/runs?per_page=30',
             '--jq', '[.workflow_runs[] | {status, conclusion, created_at}]'],
            capture_output=True, text=True, timeout=30
        )
        txt = out.stdout.strip()
        runs = json.loads(txt) if txt else []
    except Exception:
        runs = []
    return {'repo': repo, 'wf_id': wfid, 'wf_name': name, 'wf_state': state, 'runs': runs}

results = []
with ThreadPoolExecutor(max_workers=10) as ex:
    futs = [ex.submit(fetch, j) for j in jobs]
    for i, fut in enumerate(as_completed(futs)):
        results.append(fut.result())
        if (i + 1) % 100 == 0:
            print(f'{i+1}/{len(jobs)}')

with open('/tmp/wf_runs_range.json', 'w') as f:
    json.dump(results, f)
print('done', len(results))
