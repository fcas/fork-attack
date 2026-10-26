"""Test of the Complexity Theory propositions C1 and C2 (C3 is in centrality.py).

Article, Section "Testing the Complexity Propositions".

    C1 (interconnection): libraries that declare more Python dependencies have
        more dependency findings (Dependabot and Semgrep Supply Chain). Tested
        on the repositories that declare at least one dependency, since a
        vulnerable dependency can only be flagged if it is declared.
    C2 (size): larger libraries (lines of code) have more source-code findings
        (CodeQL); also tested on the density of findings per thousand lines.

The findings are the filtered ones the disclosure step reports
(security_issues.py), so FORKS_DIR must point to the local fork clones.

Usage:
    FORKS_DIR=../forks python -m fork_attack.analyses.complexity [--write | --check]
"""
import csv
from statistics import median

from scipy.stats import spearmanr

from fork_attack import security_issues as si
from fork_attack.analyses.expected import handle

DEPS = "fork_attack/repositories_static_deps_count.csv"
LOC = "fork_attack/repositories_loc.csv"


def rho(xs, ys):
    r = spearmanr(xs, ys)
    return {"n": len(xs), "rho": round(float(r.statistic), 2), "p": float(f"{r.pvalue:.2g}")}


def main():
    snapshot = si.latest_dir("*_dependabot_alerts.json")
    findings = si.collect(snapshot, si.latest_dir("semgrep_findings.json") / "semgrep_findings.json",
                          si.latest_dir("secret_scanning_alerts.json") / "secret_scanning_alerts.json", True)
    with open(DEPS, encoding="utf-8") as f:
        deps = {r["repo_name"]: int(r["python_deps_counted"]) for r in csv.DictReader(f)}
    with open(LOC, encoding="utf-8") as f:
        loc = {r["repo_name"]: int(r["total_loc"]) for r in csv.DictReader(f)}

    repos = [(name, findings.get(full, {})) for name, full in si.upstreams().items() if name in deps and name in loc]
    dep_findings = {n: len(f.get("dependabot", [])) + len(f.get("ssc", [])) for n, f in repos}
    code_findings = {n: len(f.get("codeql", [])) for n, f in repos}

    declaring = [n for n, _ in repos if deps[n] > 0]
    exposed = [n for n in declaring if dep_findings[n] > 0]
    unexposed = [n for n in declaring if dep_findings[n] == 0]
    sized = [n for n, _ in repos]
    result = {
        "C1_deps_vs_dependency_findings": rho([deps[n] for n in declaring], [dep_findings[n] for n in declaring]),
        "C1_median_deps": {"with_findings": {"n": len(exposed), "median": median(deps[n] for n in exposed)},
                           "without_findings": {"n": len(unexposed), "median": median(deps[n] for n in unexposed)}},
        "C2_loc_vs_code_findings": rho([loc[n] for n in sized], [code_findings[n] for n in sized]),
        "C2_loc_vs_findings_per_kloc": rho([loc[n] for n in sized],
                                           [code_findings[n] / (loc[n] / 1000) for n in sized]),
    }
    handle("complexity", result)


if __name__ == "__main__":
    main()
