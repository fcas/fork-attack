"""Reports the latest run of the CodeQL, Semgrep, Dependabot, and dependency-graph workflows of each fork.

One-off check used during the extraction. Reads repository names from
/tmp/all_repos.txt and writes /tmp/latest_runs_check.json; needs GITHUB_OWNER
and the gh CLI.
"""
import os
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

OWNER = os.environ["GITHUB_OWNER"]

with open('/tmp/all_repos.txt') as f:
    repos = [l.strip() for l in f if l.strip()]

def fetch(repo):
    try:
        out = subprocess.run(
            ['gh', 'api', f'repos/{OWNER}/{repo}/actions/workflows',
             '--jq', '[.workflows[] | {id, name}]'],
            capture_output=True, text=True, timeout=20
        )
        wfs = json.loads(out.stdout) if out.stdout.strip() else []
    except Exception:
        wfs = []

    result = {'repo': repo}
    for wf in wfs:
        name = wf['name']
        if name not in ('CodeQL', 'Semgrep', 'Dependabot Updates', 'Dependency Graph'):
            continue
        try:
            out = subprocess.run(
                ['gh', 'api', f'repos/{OWNER}/{repo}/actions/workflows/{wf["id"]}/runs?per_page=1',
                 '--jq', '.workflow_runs[0] | {status, conclusion, created_at}'],
                capture_output=True, text=True, timeout=20
            )
            run = json.loads(out.stdout) if out.stdout.strip() else None
        except Exception:
            run = None
        result[name] = run
    return result

results = []
with ThreadPoolExecutor(max_workers=10) as ex:
    futs = [ex.submit(fetch, r) for r in repos]
    for i, fut in enumerate(as_completed(futs)):
        results.append(fut.result())
        if (i + 1) % 50 == 0:
            print(f'{i+1}/{len(repos)}')

with open('/tmp/latest_runs_check.json', 'w') as f:
    json.dump(results, f)
print('done', len(results))
