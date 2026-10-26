"""Dependencies between the corpus libraries, for the site's supply-chain tab.

For each fork, at the HEAD frozen in data/<date>/provenance.json, reads the
Python dependency manifests (requirements*.txt, requirements/*.txt,
pyproject.toml, setup.py, setup.cfg, Pipfile) and keeps the declared runtime
packages that are themselves corpus libraries, matched through their PyPI
package name. Development-only manifests and sections (docs, tests, linting,
CI, examples, extras) are skipped. A link A -> B means that A declares B's
package.

It also lists, from the knowledge graph export (site/ckg.json), the
vulnerable dependencies each library declares, so the tab can show the shared
hubs.

Usage:
    FORKS_DIR=../forks python -m fork_attack.supply_chain
"""
import csv
import json
import os
import re
import subprocess
from pathlib import Path

from fork_attack.corpus_table import POPULARITY
from fork_attack.utils import extraction_date

OUT = Path("site/supply.json")
# Conda environment files are left out: in these projects they describe development environments.
MANIFEST = re.compile(r"(^|/)(requirements[^/]*\.txt|requirements/[^/]+\.txt|pyproject\.toml|setup\.py|setup\.cfg|"
                      r"Pipfile)$")
SKIP_DIRS = re.compile(r"(^|/)(\.[^/]+|node_modules|vendor|third_party|site-packages|\.venv|venv|docs?|tests?|examples?|benchmarks?|ci|\.github|tools|scripts)/")
# Development-only manifests (documentation, tests, linting, CI, examples) are not runtime dependencies.
DEV_FILE = re.compile(r"(doc|test|dev|lint|ci|build|example|bench|notebook|tutorial|style|typing|mypy|optional|extra|constraint)", re.I)
NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def git(repo, *args):
    r = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""


QUOTED = re.compile(r"""["']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;@][^"']*)?["']""")
SECTION = re.compile(r"(install_requires|(?<![-_])dependencies)\s*[=:]\s*([\[\{\(])",
                     re.I)
CLOSE = {"[": "]", "{": "}", "(": ")"}


def lines_names(text):
    names = set()
    for line in text.splitlines():
        line = line.split("#")[0].strip()
        if not line or line.startswith(("-", "[", "http", "git+", ".")) or ":" in line.split()[0]:
            continue
        m = NAME.match(line)
        if m:
            names.add(normalize(m.group(1)))
    return names


def bracketed(text, start, opener):
    """Text between an opening bracket at start and its matching close."""
    depth, close = 0, CLOSE[opener]
    for k in range(start, len(text)):
        depth += text[k] == opener
        depth -= text[k] == close
        if depth == 0:
            return text[start:k + 1]
    return text[start:]


def toml_tables(text, prefixes):
    out, current = [], None
    for line in text.splitlines():
        header = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if header:
            current = header.group(1).strip()
            continue
        if current and current.startswith(prefixes):
            out.append(line)
    return "\n".join(out)


def requirement_names(path, text):
    """Declared package names, read only from the dependency parts of each manifest type."""
    name = path.rsplit("/", 1)[-1]
    if name.endswith(".txt"):
        return lines_names(text)
    if name.startswith("environment."):
        deps = text.split("dependencies:", 1)[-1]
        return {normalize(n) for n in re.findall(r"^\s*-\s*(?:pip:\s*)?([A-Za-z0-9][A-Za-z0-9._-]*)", deps, re.M)}
    if name == "Pipfile":
        return {normalize(k) for k in re.findall(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=",
                                               toml_tables(text, ("packages", "dev-packages")), re.M)}
    names = set()
    for m in SECTION.finditer(text):
        names |= {normalize(n) for n in QUOTED.findall(bracketed(text, m.end() - 1, m.group(2)))}
    if name == "pyproject.toml":
        tables = toml_tables(text, ("tool.poetry.dependencies",))
        names |= {normalize(n) for n in QUOTED.findall(tables)}
        names |= {normalize(k) for k in re.findall(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=", tables, re.M)}
    if name == "setup.cfg":
        block = re.search(r"install_requires\s*=\s*\n((?:[ \t]+.+\n?)+)", text)
        if block:
            names |= lines_names(block.group(1))
    return names - {"python"}  # runtime dependencies only: install_requires / [project] dependencies


def declared(repo, head):
    files = [f for f in git(repo, "ls-tree", "-r", "--name-only", head).splitlines()
             if MANIFEST.search(f) and not SKIP_DIRS.search(f)
             and ("/" not in f or f.startswith("requirements/"))  # the project's own manifests, not subpackages
             and not DEV_FILE.search(f.rsplit("/", 1)[-1].replace("requirements", ""))]
    names = set()
    for f in files:
        names |= requirement_names(f, git(repo, "show", f"{head}:{f}"))
    return names


def main():
    forks = os.environ.get("FORKS_DIR", "../forks")
    with open(f"data/{extraction_date()}/provenance.json", encoding="utf-8") as f:
        heads = {k.lower(): v for k, v in json.load(f)["fork_heads"].items()}
    with open(POPULARITY, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    package_of = {r["repo"]: normalize(r["pypi_package"]) for r in rows if r["pypi_package"]}
    repo_of_package = {p: repo for repo, p in package_of.items()}

    edges, deps_found = [], {}
    for r in rows:
        repo, short = r["repo"], r["repo"].split("/")[1]
        path = Path(forks) / short
        head = heads.get(short.lower())
        if not head or not path.exists():
            continue
        names = declared(str(path), head)
        deps_found[repo] = len(names)
        for name in sorted(names):
            target = repo_of_package.get(name)
            if target and target != repo:
                edges.append([repo, target])

    # Vulnerable dependencies per library, from the knowledge graph export.
    ckg = json.loads(Path("site/ckg.json").read_text(encoding="utf-8"))
    cls = {c: i for i, c in enumerate(ckg["classes"])}
    rel = {c: i for i, c in enumerate(ckg["relations"])}
    nodes = ckg["nodes"]
    short_to_repo = {r["repo"].split("/")[1].lower(): r["repo"] for r in rows}
    vulnerable = {}
    for s, t, e in ckg["edges"]:
        if e == rel["repositories_dependencies"]:
            a, b = (s, t) if nodes[s][0] == cls["repositories"] else (t, s)
            repo = short_to_repo.get(nodes[a][1].lower())
            if repo:
                vulnerable.setdefault(repo, set()).add(nodes[b][1])
    advisories = {}
    for s, t, e in ckg["edges"]:
        if e == rel["gh_security_advisory"]:
            advisories[nodes[s][1]] = advisories.get(nodes[s][1], 0) + 1

    data = {
        "libraries": [{"repo": r["repo"], "package": r["pypi_package"], "status": r["status"],
                       "downloads": int(float(r["downloads_last_month"] or 0)), "stars": int(float(r["stars"] or 0)),
                       "declared": deps_found.get(r["repo"], 0),
                       "vulnerable": sorted(vulnerable.get(r["repo"], []))} for r in rows],
        "edges": edges,
        "advisories": advisories,
    }
    OUT.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    linked = {a for a, _ in edges} | {b for _, b in edges}
    print(f"wrote {OUT}: {len(edges)} links among {len(linked)} libraries; "
          f"{sum(1 for v in deps_found.values() if v)} libraries with parsed manifests")


if __name__ == "__main__":
    main()
