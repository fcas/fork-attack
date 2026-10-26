"""Switches the Dependabot schedule of every local fork clone from a cron interval back to daily.

Edits .github/dependabot.yml in each clone under FORKS_DIR that uses a cron
interval, then commits, rebases, and pushes the change; other clones are left
untouched.
"""
import re
import subprocess
import glob
import os

BASE = os.environ["FORKS_DIR"]

def run(cmd, cwd, timeout=60):
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)

paths = glob.glob(f"{BASE}/*/.github/dependabot.yml")
fixed, skipped, errors = 0, 0, 0

for path in paths:
    repo_dir = os.path.dirname(os.path.dirname(path))
    repo = os.path.basename(repo_dir)
    with open(path) as f:
        content = f.read()
    if 'interval: "cron"' not in content:
        continue
    new_content = re.sub(
        r'interval:\s*"cron"\n(\s*)cron:\s*"[^"]*"\n',
        'interval: "daily"\n',
        content,
    )
    if new_content == content:
        print(f"{repo}: pattern not matched, skipped")
        skipped += 1
        continue
    with open(path, "w") as f:
        f.write(new_content)

    run(["git", "add", ".github/dependabot.yml"], repo_dir)
    msg = (
        "chore: revert Dependabot schedule to daily now that provisioning succeeded (vulnerability-alerts toggle / cron re-trigger)\n\n"
        "Co-Authored-By: Claude <noreply@anthropic.com>\n"
        "AI-Assisted: yes\n"
        "AI-Tool: claude-code"
    )
    commit = run(["git", "commit", "-m", msg], repo_dir)
    if commit.returncode != 0:
        print(f"{repo}: commit failed -- {commit.stderr[:150]}")
        errors += 1
        continue
    branch = run(["git", "branch", "--show-current"], repo_dir).stdout.strip()
    run(["git", "fetch", "origin"], repo_dir)
    rebase = run(["git", "rebase", f"origin/{branch}"], repo_dir)
    if rebase.returncode != 0:
        run(["git", "rebase", "--abort"], repo_dir)
        print(f"{repo}: rebase failed -- {rebase.stderr[:150]}")
        errors += 1
        continue
    push = run(["git", "push", "origin", branch], repo_dir, timeout=60)
    if push.returncode != 0:
        print(f"{repo}: push failed -- {push.stderr[:150]}")
        errors += 1
        continue
    fixed += 1

print(f"fixed={fixed} skipped={skipped} errors={errors}")
