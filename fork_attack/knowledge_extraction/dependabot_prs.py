"""Collects the pull requests Dependabot opened in each upstream repository of the corpus.

Covers the two years before the extraction date, as archival evidence of how
maintainers handle dependency updates (whether they merge them, and how
fast). Read-only: GitHub GraphQL search, with no write to any repository.

The window is fixed (WINDOW_START..WINDOW_END), so a later collection measures
the same pull requests, although their state can keep changing; the
collection date is recorded in the output.

Usage:
    GITHUB_TOKEN=... python -m fork_attack.knowledge_extraction.dependabot_prs

Writes data/<today>/dependabot_prs.json.
"""
import json
import os
import time
from datetime import date

import requests

from fork_attack.settings import repositories
from fork_attack.utils import DATA_DIR

WINDOW_START = "2024-08-16"
WINDOW_END = "2026-08-16"
API = "https://api.github.com/graphql"
QUERY = """
query($q: String!, $cursor: String) {
  search(query: $q, type: ISSUE, first: 100, after: $cursor) {
    issueCount
    pageInfo { hasNextPage endCursor }
    nodes { ... on PullRequest { number createdAt mergedAt closedAt state title } }
  }
}
"""


def search(session, q):
    nodes, cursor = [], None
    while True:
        for attempt in range(5):
            r = session.post(API, json={"query": QUERY, "variables": {"q": q, "cursor": cursor}})
            body = r.json() if r.ok else {}
            if body.get("data"):
                break
            time.sleep(15 * (attempt + 1))
        else:
            raise RuntimeError(f"search failed: {q}: {r.status_code} {r.text[:200]}")
        result = body["data"]["search"]
        nodes += result["nodes"]
        if not result["pageInfo"]["hasNextPage"]:
            return result["issueCount"], nodes
        cursor = result["pageInfo"]["endCursor"]


def chunks(start, end, months):
    """Splits [start, end] into consecutive ranges of `months` months."""
    y, m = int(start[:4]), int(start[5:7])
    lo = start
    while lo <= end:
        m2, y2 = m + months, y
        while m2 > 12:
            m2, y2 = m2 - 12, y2 + 1
        nxt = f"{y2:04d}-{m2:02d}-01"
        hi = min(end, str(date.fromisoformat(nxt).fromordinal(date.fromisoformat(nxt).toordinal() - 1)))
        yield lo, hi
        lo, y, m = nxt, y2, m2


def collect(session, full_name):
    # Search returns at most 1,000 results per query: the window is queried
    # by year, and a year above that cap is queried again month by month.
    nodes = []
    for lo, hi in chunks(WINDOW_START, WINDOW_END, 12):
        q = f"repo:{full_name} is:pr author:app/dependabot created:{lo}..{hi}"
        total, found = search(session, q)
        if total > 1000:
            found = [n for mlo, mhi in chunks(lo, hi, 1)
                     for n in search(session, f"repo:{full_name} is:pr author:app/dependabot created:{mlo}..{mhi}")[1]]
        nodes += found
    return nodes


def main():
    session = requests.Session()
    session.headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    out = {"collected_on": str(date.today()), "window": [WINDOW_START, WINDOW_END], "repositories": {}}
    for url, _, _ in repositories:
        full_name = url.replace("https://github.com/", "")
        out["repositories"][full_name] = collect(session, full_name)
        print(f"{full_name}: {len(out['repositories'][full_name])}", flush=True)
    path = DATA_DIR / str(date.today()) / "dependabot_prs.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1)
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
