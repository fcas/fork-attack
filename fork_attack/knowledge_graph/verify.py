"""Checks a freshly loaded graph against the numbers reported in the article.

The expected values are frozen in data/<date>/expected_counts.json: the size
of every collection and the derived figures the article quotes (directly
reported CWEs and CVEs, CWEs per abstraction level, and Semgrep reachability
verdicts). Any difference exits with a non-zero status, so a rebuild that
drifts (missing data, a loader that skipped findings, leftovers from an
earlier load) fails instead of passing.

Usage:
    python -m fork_attack.knowledge_graph.verify           # compare
    python -m fork_attack.knowledge_graph.verify --write   # freeze the current graph as expected
"""
import json
import sys

from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.utils import extraction_date

DERIVED = {
    "cwes_directly_reported": "RETURN LENGTH(FOR c IN cwes FILTER LENGTH(c.sources || []) > 0 RETURN 1)",
    "cves_directly_reported": "RETURN LENGTH(FOR c IN cves FILTER LENGTH(c.sources || []) > 0 RETURN 1)",
    "cwes_by_type": "FOR c IN cwes COLLECT t = c.type WITH COUNT INTO n SORT t RETURN [t, n]",
    "semgrep_ssc_by_reachability": "FOR s IN semgrep_rules COLLECT r = s.reachability WITH COUNT INTO n SORT r RETURN [r, n]",
    "repositories_with_commits": "RETURN LENGTH(FOR e IN repositories_commits COLLECT r = e._from RETURN 1)",
}


def snapshot(fa):
    counts = {c["name"]: fa.db.collection(c["name"]).count()
              for c in fa.db.collections() if not c["name"].startswith("_")}
    derived = {}
    for name, query in DERIVED.items():
        rows = list(fa.db.aql.execute(query))
        derived[name] = rows[0] if len(rows) == 1 and not isinstance(rows[0], list) else {str(k): v for k, v in rows}
    return {"collections": dict(sorted(counts.items())), "derived": derived}


def diff(expected, actual, prefix=""):
    out = []
    for key in sorted(set(expected) | set(actual)):
        e, a = expected.get(key), actual.get(key)
        if isinstance(e, dict) and isinstance(a, dict):
            out += diff(e, a, f"{prefix}{key}.")
        elif e != a:
            out.append(f"{prefix}{key}: expected {e}, got {a}")
    return out


def main():
    path = f"data/{extraction_date()}/expected_counts.json"
    actual = snapshot(ForkAttackGraph())
    if "--write" in sys.argv:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(actual, f, indent=1)
        print(f"wrote {path}")
        return
    with open(path, encoding="utf-8") as f:
        expected = json.load(f)
    problems = diff(expected, actual)
    for line in problems:
        print(f"MISMATCH {line}")
    if problems:
        sys.exit(1)
    n_docs = sum(actual["collections"].values())
    print(f"OK: {len(actual['collections'])} collections, {n_docs} documents/edges match {path}")


if __name__ == '__main__':
    main()
