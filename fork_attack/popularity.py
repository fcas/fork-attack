"""Popularity score and activity status of the 273 upstream repositories.

Popularity combines GitHub repository metrics with PyPI downloads:

    score = 0.25 * P(stars) + 0.25 * P(downloads) + 0.20 * P(used_by) + 0.15 * P(contributors)
          + 0.10 * P(forks) + 0.05 * P(watchers)

where P(x) is the percentile rank (0-100) of log(1 + x) within the corpus, so a
single very large project does not flatten everyone else. Downloads are the last
30 days reported by pypistats.org for the repository's PyPI package; a
repository without an identifiable package counts as 0 downloads (column
`pypi_package` empty). `used_by` is the number of repositories that depend on
it, as shown by GitHub's dependency graph ("Used by", network/dependents page);
`contributors` counts all contributors, anonymous ones included.

Activity is reported separately and does not change the score:
    archived  the repository is archived on GitHub;
    stale     the last commit on the default branch is more than STALE_DAYS old;
    active    otherwise.

All requests are read-only.

Usage:
    GITHUB_TOKEN=$(gh auth token) FORKS_DIR=../forks python -m fork_attack.popularity
"""
import argparse
import configparser
import csv
import datetime as dt
import math
import os
import re
import time
import tomllib
from pathlib import Path

import requests

from fork_attack.settings import repositories

STALE_DAYS = 365
WEIGHTS = {"stars": 0.25, "downloads": 0.25, "used_by": 0.20, "contributors": 0.15, "forks": 0.10, "watchers": 0.05}
DATA = Path(__file__).resolve().parent.parent / "data"


def upstreams():
    return [url.replace("https://github.com/", "").strip("/") for url, _b, _f in repositories]


def github_metrics(session, repos):
    out = {}
    for i in range(0, len(repos), 40):
        chunk = repos[i:i + 40]
        fields = ("nameWithOwner stargazerCount forkCount watchers { totalCount } isArchived pushedAt "
                  "defaultBranchRef { target { ... on Commit { committedDate } } }")
        query = "query {" + " ".join(
            f'r{j}: repository(owner: "{r.split("/")[0]}", name: "{r.split("/")[1]}") {{ {fields} }}'
            for j, r in enumerate(chunk)) + "}"
        resp = session.post("https://api.github.com/graphql", json={"query": query}, timeout=60)
        resp.raise_for_status()
        data = resp.json().get("data") or {}
        for j, r in enumerate(chunk):
            out[r] = data.get(f"r{j}")
    return out


def contributors(session, full):
    """All contributors (anonymous included), from the last page of a per_page=1 listing."""
    for attempt in range(4):
        r = session.get(f"https://api.github.com/repos/{full}/contributors",
                        params={"per_page": 1, "anon": "true"}, timeout=60)
        if r.status_code == 200:
            last = re.search(r'[?&]page=(\d+)>; rel="last"', r.headers.get("link", ""))
            return int(last.group(1)) if last else len(r.json())
        if r.status_code in (202, 403, 429, 502):  # 202: statistics still being computed
            time.sleep(5 * 2 ** attempt)
            continue
        return 0
    return 0


def used_by(session, full):
    """(repositories, packages) depending on this one, from GitHub's dependents page."""
    for attempt in range(4):
        r = session.get(f"https://github.com/{full}/network/dependents", timeout=60)
        if r.status_code == 200:
            text = re.sub(r"<[^>]+>", " ", r.text)
            repos = re.search(r"([\d,]+)\s+Repositories", text)
            pkgs = re.search(r"([\d,]+)\s+Packages", text)
            num = lambda m: int(m.group(1).replace(",", "")) if m else 0
            return num(repos), num(pkgs)
        if r.status_code in (429, 502, 503):
            time.sleep(10 * 2 ** attempt)
            continue
        return 0, 0
    return 0, 0


def declared_package(clone):
    """Package name declared in the clone's packaging metadata, if any."""
    pyproject = clone / "pyproject.toml"
    if pyproject.exists():
        try:
            meta = tomllib.loads(pyproject.read_text(errors="ignore"))
            name = meta.get("project", {}).get("name") or meta.get("tool", {}).get("poetry", {}).get("name")
            if name:
                return name
        except tomllib.TOMLDecodeError:
            pass
    setup_cfg = clone / "setup.cfg"
    if setup_cfg.exists():
        cfg = configparser.ConfigParser(interpolation=None)
        try:
            cfg.read_string(setup_cfg.read_text(errors="ignore"))
            if cfg.has_option("metadata", "name"):
                return cfg.get("metadata", "name").strip()
        except configparser.Error:
            pass
    setup_py = clone / "setup.py"
    if setup_py.exists():
        m = re.search(r"""\bname\s*=\s*['"]([A-Za-z0-9_.\-]+)['"]""", setup_py.read_text(errors="ignore"))
        if m:
            return m.group(1)
    return None


def pypi_project(session, name):
    resp = session.get(f"https://pypi.org/pypi/{name}/json", timeout=30)
    return resp.json()["info"] if resp.status_code == 200 else None


def points_to(info, full):
    urls = [info.get("home_page") or "", info.get("download_url") or ""] + list((info.get("project_urls") or {}).values())
    return any(f"github.com/{full.lower()}" in (u or "").lower().rstrip("/") for u in urls)


def resolve_package(session, full, forks_dir):
    """Returns (package, how). A declared name is trusted; the repository name is
    only used as a fallback when the PyPI project links back to this repository."""
    declared = declared_package(forks_dir / full.split("/")[1]) if forks_dir else None
    if declared and pypi_project(session, declared):
        return declared, "declared"
    repo_name = full.split("/")[1]
    info = pypi_project(session, repo_name)
    if info and points_to(info, full):
        return info["name"], "repo-name, links back"
    return None, "not found"


def downloads_last_month(session, package):
    for attempt in range(4):
        resp = session.get(f"https://pypistats.org/api/packages/{package.lower()}/recent", timeout=30)
        if resp.status_code == 200:
            return resp.json()["data"]["last_month"]
        if resp.status_code == 404:
            return 0
        time.sleep(5 * 2 ** attempt)
    raise RuntimeError(f"pypistats failed for {package}: {resp.status_code}")


def percentile_ranks(values):
    """Average-rank percentile (0-100) of log(1 + v)."""
    logs = [math.log1p(v) for v in values]
    order = sorted(range(len(logs)), key=lambda i: logs[i])
    ranks = [0.0] * len(logs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and logs[order[j + 1]] == logs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            ranks[order[k]] = (i + j) / 2
        i = j + 1
    n = len(values) - 1 or 1
    return [100 * r / n for r in ranks]


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, default=None, help="CSV path (default: data/<today>/repo_popularity.csv)")
    args = parser.parse_args()

    today = dt.date.today()
    out = args.out or DATA / today.isoformat() / "repo_popularity.csv"
    forks_dir = Path(os.environ["FORKS_DIR"]) if os.environ.get("FORKS_DIR") else None

    gh = requests.Session()
    gh.headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"
    web = requests.Session()
    web.headers["User-Agent"] = "fork-attack research (popularity score)"

    repos = upstreams()
    meta = github_metrics(gh, repos)
    rows = []
    for full in repos:
        m = meta.get(full)
        if not m:
            print(f"not found on GitHub: {full}")
            continue
        package, how = resolve_package(web, full, forks_dir)
        downloads = downloads_last_month(web, package) if package else 0
        dep_repos, dep_pkgs = used_by(web, full)
        n_contrib = contributors(gh, full)
        time.sleep(1)
        commit = ((m.get("defaultBranchRef") or {}).get("target") or {}).get("committedDate") or m["pushedAt"]
        days = (today - dt.date.fromisoformat(commit[:10])).days
        status = "archived" if m["isArchived"] else ("stale" if days > STALE_DAYS else "active")
        rows.append({"repo": full, "stars": m["stargazerCount"], "forks": m["forkCount"],
                     "watchers": m["watchers"]["totalCount"], "used_by": dep_repos, "used_by_packages": dep_pkgs,
                     "contributors": n_contrib, "pypi_package": package or "",
                     "package_source": how, "downloads_last_month": downloads,
                     "last_commit": commit[:10], "days_since_commit": days, "status": status})

    pct = {k: percentile_ranks([r["downloads_last_month" if k == "downloads" else k] for r in rows])
           for k in WEIGHTS}
    for i, r in enumerate(rows):
        r["popularity_score"] = round(sum(w * pct[k][i] for k, w in WEIGHTS.items()), 1)
    rows.sort(key=lambda r: -r["popularity_score"])
    for rank, r in enumerate(rows, 1):
        r["rank"] = rank

    out.parent.mkdir(parents=True, exist_ok=True)
    cols = ["rank", "repo", "popularity_score", "status", "stars", "forks", "watchers", "used_by",
            "used_by_packages", "contributors", "downloads_last_month", "pypi_package", "package_source",
            "last_commit", "days_since_commit"]
    with out.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        w.writerows({c: r[c] for c in cols} for r in rows)
    print(f"{len(rows)} repositories -> {out}")


if __name__ == "__main__":
    main()
