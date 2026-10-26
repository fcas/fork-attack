"""Test of the Complexity Theory proposition C3 on concentration and propagation.

Article, Section "Testing the Complexity Propositions".

    C3a (concentration): dependencies declared by more libraries of the corpus
        carry more known vulnerabilities (distinct CVEs reached through their
        GitHub advisories in the graph).
    C3b (propagation): the libraries on which the ecosystem depends most (PyPI
        downloads; dependents in GitHub's dependency graph) are no less exposed
        than the others, so their exposure reaches more dependents.

C3b uses the same population as C1: the repositories that declare at least
one Python dependency. Exposure is the number of dependency findings
(Dependabot and Semgrep Supply Chain) and of confirmed-reachable findings.
All tests use Spearman's rank correlation.

Usage:
    python -m fork_attack.analyses.centrality [--write | --check]
"""
import csv

from scipy.stats import spearmanr

from fork_attack.analyses.expected import handle
from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.knowledge_graph.graph_dependabot import dependabot_python_data
from fork_attack.utils import canonical_repo_name

POPULARITY = "data/2026-10-22/repo_popularity.csv"
TOE_DATASET = "data/2026-10-23/toe_dataset.csv"
MANIFEST_DEPS = "fork_attack/repositories_manifest_deps.csv"

PACKAGES = """
FOR d IN dependencies
  RETURN {
    repos: LENGTH(FOR r IN 1..1 INBOUND d repositories_dependencies RETURN DISTINCT r._key),
    cves: LENGTH(FOR g IN 1..1 OUTBOUND d gh_security_advisory
                 FOR c IN 1..1 OUTBOUND g ghsa_cve RETURN DISTINCT c._key)
  }
"""
SSC_PER_REPO = """
FOR s IN semgrep_rules
  FILTER @verdicts == [] OR s.reachability IN @verdicts
  FOR c IN 1..1 OUTBOUND s semgrep_rules_commits
  FOR r IN 1..1 INBOUND c repositories_commits
  COLLECT repo = r._key WITH COUNT INTO n
  RETURN [repo, n]
"""


def rho(xs, ys):
    r = spearmanr(xs, ys)
    return {"n": len(xs), "rho": round(float(r.statistic), 2), "p": float(f"{r.pvalue:.2g}")}


def main():
    db = ForkAttackGraph().db
    packages = list(db.aql.execute(PACKAGES))
    ssc = dict(db.aql.execute(SSC_PER_REPO, bind_vars={"verdicts": []}))
    reachable = dict(db.aql.execute(SSC_PER_REPO, bind_vars={"verdicts": ["reachable", "always reachable"]}))
    dependabot = dependabot_python_data["repo_name"].map(canonical_repo_name).value_counts().to_dict()

    with open(MANIFEST_DEPS, encoding="utf-8") as f:
        declaring = [r["repo_name"].lower() for r in csv.DictReader(f) if int(r["total_python_deps"] or 0) > 0]
    with open(POPULARITY, encoding="utf-8") as f:
        downloads = {r["repo"].split("/")[1].lower(): float(r["downloads_last_month"] or 0) for r in csv.DictReader(f)}
    with open(TOE_DATASET, encoding="utf-8") as f:
        dependents = {r["repo"].split("/")[1].lower(): int(r["used_by"]) for r in csv.DictReader(f)}

    exposure = {k: dependabot.get(k, 0) + ssc.get(k, 0) for k in declaring}
    with_downloads = [k for k in declaring if k in downloads]
    with_dependents = [k for k in declaring if k in dependents]
    result = {
        "C3a_package_repos_vs_cves": rho([p["repos"] for p in packages], [p["cves"] for p in packages]),
        "C3b_downloads_vs_dependency_findings": rho([downloads[k] for k in with_downloads],
                                                    [exposure[k] for k in with_downloads]),
        "C3b_downloads_vs_reachable_findings": rho([downloads[k] for k in with_downloads],
                                                   [reachable.get(k, 0) for k in with_downloads]),
        "C3b_dependents_vs_dependency_findings": rho([dependents[k] for k in with_dependents],
                                                     [exposure[k] for k in with_dependents]),
        "C3b_dependents_vs_reachable_findings": rho([dependents[k] for k in with_dependents],
                                                    [reachable.get(k, 0) for k in with_dependents]),
    }
    handle("centrality", result)


if __name__ == "__main__":
    main()
