"""Freezes and checks the numbers an analysis reports in the article.

Follows the pattern of knowledge_graph/verify.py: `--write` stores the current
result in data/<date>/expected_analyses.json, under the analysis' own
section, and `--check` fails if a rerun gives anything different.
"""
import json
import os
import sys

from fork_attack.utils import extraction_date


def path():
    return f"data/{extraction_date()}/expected_analyses.json"


def handle(section, result):
    """Prints `result`, then writes or checks it according to sys.argv."""
    print(json.dumps(result, indent=1))
    stored = {}
    if os.path.exists(path()):
        with open(path(), encoding="utf-8") as f:
            stored = json.load(f)
    if "--write" in sys.argv:
        stored[section] = result
        with open(path(), "w", encoding="utf-8") as f:
            json.dump(stored, f, indent=1)
        print(f"wrote {section} to {path()}")
    elif "--check" in sys.argv:
        if stored.get(section) != result:
            print(f"MISMATCH {section}: result differs from {path()}")
            sys.exit(1)
        print(f"OK: {section} matches {path()}")
