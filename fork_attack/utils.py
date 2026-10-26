"""Helpers shared by the pipeline, the loaders, and the analyses.

Extraction date and analysis window, canonical repository names and PEP 503
package names, the provenance filter (has_provenance, backed by the local
clones in FORKS_DIR or by the frozen provenance.json), and small ArangoDB
helpers (upsert_edge, add_source).
"""
import ast
import atexit
import json
import os
import re
import subprocess
from datetime import date, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

from fork_attack.settings import repositories

FORKS_DIR = os.environ.get("FORKS_DIR")
# When set (together with FORKS_DIR), every has_provenance() decision is
# recorded and written to data/<date>/provenance.json at exit, so the graph
# can later be rebuilt without the 273 local clones (see has_provenance).
PROVENANCE_RECORD = os.environ.get("PROVENANCE_RECORD")


# Repository-level data/ directory, independent of the working directory each
# script happens to run from.
DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def extraction_date():
    """Date directory this pipeline's raw extraction (estige.py) and every
    output derived from it are persisted under. Defaults to the frozen
    extraction the article reports; set EXTRACTION_DATE (e.g. to today's date)
    to run a new collection into its own directory instead."""
    return os.environ.get("EXTRACTION_DATE") or "2026-08-16"


def analysis_date_range():
    """The two calendar days this study accepts a codeql/dependabot/semgrep
    alert as coming from a run it actually executed: today and yesterday,
    covering the overnight-to-morning window these scans run in."""
    today = date.today()
    return (str(today - timedelta(days=1)), str(today))


def canonical_repo_name(repo_name):
    if not repo_name:
        return repo_name
    return repo_name.lower()


def repo_short_name(full_name):
    """Strips any `owner/` prefix from a Semgrep repository name. The owner of
    the forks differs between the study's own account and the anonymized
    dataset (`anonymized-for-blind-review/<repo>`), and only the repo name
    identifies a corpus entry, so the prefix is dropped whatever it is instead
    of matching it against GITHUB_OWNER."""
    if not full_name:
        return full_name
    return full_name.rsplit("/", 1)[-1]


def normalize_package_name(name):
    """PEP 503 normalization of a PyPI package name (`Jinja2`, `jinja2` and
    `jinja_2`-style variants all name the same package), so each dependency
    becomes a single `dependencies` node however a manifest spells it."""
    if not name or not isinstance(name, str):
        return name
    return re.sub(r"[-_.]+", "-", name).lower()


# The canonical 273-repo corpus, keyed the same way graph vertices are --
# any repo name outside this set (e.g. a stale fork left over from an
# earlier corpus iteration, still visible to org-wide API queries like
# Semgrep's findings endpoint) must never be inserted into the graph.
KNOWN_REPOS = {
    canonical_repo_name(url.replace("https://github.com/", "").split("/")[1])
    for url, _, _ in repositories
}


def is_known_repo(repo_name):
    return canonical_repo_name(repo_name) in KNOWN_REPOS


def provenance_manifest_path():
    return f"data/{extraction_date()}/provenance.json"


_provenance_manifest = None
_provenance_recorded = {}


def _load_provenance_manifest():
    global _provenance_manifest
    if _provenance_manifest is None:
        with open(provenance_manifest_path(), encoding="utf-8") as f:
            _provenance_manifest = json.load(f)["paths"]
    return _provenance_manifest


def has_provenance(repo_name, path):
    """Whether `path` genuinely exists at the current HEAD of `repo_name`'s
    local clone. CodeQL/Dependabot/Semgrep all freeze a finding's file
    location at first detection and don't necessarily re-validate it on
    every later scan that reconfirms the underlying issue -- a rescan that
    doesn't touch that exact file leaves a stale path pointing at code long
    since removed or renamed upstream. Only alerts with real backing in the
    repo's current tree belong in this graph.

    With FORKS_DIR set, the check runs against the local clones (and is
    recorded when PROVENANCE_RECORD is also set). Without it, the decision is
    read from data/<date>/provenance.json, recorded from the clones as they
    stood at the extraction date, so a rebuild does not depend on whatever
    commit each clone has moved to since."""
    if not path or not isinstance(path, str):
        return False
    if not FORKS_DIR:
        return _load_provenance_manifest().get(repo_name, {}).get(path, False)
    repo_dir = os.path.join(FORKS_DIR, repo_name)
    result = os.path.isdir(repo_dir) and os.path.isfile(os.path.join(repo_dir, path.lstrip("/")))
    if PROVENANCE_RECORD:
        _provenance_recorded.setdefault(repo_name, {})[path] = result
    return result


@atexit.register
def _write_provenance_manifest():
    if not (FORKS_DIR and PROVENANCE_RECORD and _provenance_recorded):
        return
    heads = {}
    for repo_name in sorted(_provenance_recorded):
        repo_dir = os.path.join(FORKS_DIR, repo_name)
        r = subprocess.run(["git", "-C", repo_dir, "rev-parse", "HEAD"], capture_output=True, text=True)
        heads[repo_name] = r.stdout.strip() if r.returncode == 0 else None
    with open(provenance_manifest_path(), "w", encoding="utf-8") as f:
        json.dump({
            "extraction_date": extraction_date(),
            "fork_heads": heads,
            "paths": {repo: dict(sorted(paths.items())) for repo, paths in sorted(_provenance_recorded.items())},
        }, f, indent=1, sort_keys=False)


def row_to_json(row, pattern, column_prefix):
    rule = row.filter(regex=pattern)
    df = pd.DataFrame([rule.to_list()], columns=rule.index)
    df.columns = df.columns.str.replace(column_prefix, "", regex=True)
    df = df.replace(np.nan, None)
    return df.to_dict(orient="index")[0]


def upsert_edge(edge_collection, doc):
    if not edge_collection.has(doc):
        edge_collection.insert(doc)


def add_source(db, collection_name, key, source):
    """Appends `source` (e.g. "codeql", "dependabot", "semgrep ssc",
    "semgrep sast") to a CVE/CWE node's `sources` array, deduplicated, without
    clobbering whatever the node's other loader already wrote there. Node-level
    (not edge-level): this study only needs to know which tools ever reported
    a given CVE/CWE, not to re-derive that per finding instance."""
    db.aql.execute(
        "FOR d IN @@col FILTER d._key == @key "
        "UPDATE d WITH { sources: APPEND(d.sources ? d.sources : [], [@source], true) } IN @@col",
        bind_vars={"@col": collection_name, "key": key, "source": source}
    )


def normalize_tag(x):
    x = x.replace("external/cwe/", "")
    x = ast.literal_eval(x)
    if "security" in x:
        x.remove("security")
    if "correctness" in x:
        x.remove("correctness")
    if "serialization" in x:
        x.remove("serialization")
    return str(x)
