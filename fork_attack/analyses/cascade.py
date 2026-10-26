"""How far a single vulnerability spreads across the corpus.

Article, Section "Discussion", paragraph "The supply chain as a digital
infrastructure": how many repositories each Dependabot CVE affects, which
vulnerable packages are shared by the most repositories, and how many
confirmed-reachable CVEs are reachable in more than one repository.

Dependabot alerts are filtered exactly as graph_dependabot.py loads them (pip
ecosystem, open, provenance), and package names are normalized (PEP 503), so
the counts match the graph.

Usage:
    python -m fork_attack.analyses.cascade [--write | --check]
"""
from fork_attack.analyses.expected import handle
from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.knowledge_graph.graph_dependabot import dependabot_python_data
from fork_attack.utils import canonical_repo_name, normalize_package_name

TOP_PACKAGES = 5

REACHABLE_CVE_REPOS = """
FOR s IN semgrep_rules
  FILTER s.reachability IN ["reachable", "always reachable"]
  FOR cve IN 1..1 OUTBOUND s semgrep_rules_cves
  FOR c IN 1..1 OUTBOUND s semgrep_rules_commits
  FOR r IN 1..1 INBOUND c repositories_commits
  COLLECT id = cve._key INTO g
  RETURN {cve: id, repos: LENGTH(UNIQUE(g[*].r._key))}
"""


def main():
    alerts = dependabot_python_data.assign(
        repo=dependabot_python_data["repo_name"].map(canonical_repo_name),
        package=dependabot_python_data["dependency.package.name"].map(normalize_package_name),
    )
    per_cve = alerts.dropna(subset=["security_advisory.cve_id"]).groupby("security_advisory.cve_id")["repo"].nunique()
    per_package = alerts.groupby("package")["repo"].nunique().sort_values(ascending=False, kind="stable")
    top = per_package.head(TOP_PACKAGES)
    widest = per_cve.sort_values(ascending=False, kind="stable")
    widest_cve = widest.index[0]

    reachable = list(ForkAttackGraph().db.aql.execute(REACHABLE_CVE_REPOS))
    result = {
        "dependabot_alerts": int(len(alerts)),
        "repositories_with_alerts": int(alerts["repo"].nunique()),
        "cves": int(len(per_cve)),
        "cves_in_2plus_repos": int((per_cve >= 2).sum()),
        "cves_in_5plus_repos": int((per_cve >= 5).sum()),
        "cves_in_10plus_repos": int((per_cve >= 10).sum()),
        "widest_cve": {"cve": widest_cve, "repos": int(widest.iloc[0]),
                       "packages": sorted(alerts.loc[alerts["security_advisory.cve_id"] == widest_cve, "package"].unique())},
        "top_packages": {k: int(v) for k, v in top.items()},
        "repositories_covered_by_top_packages": int(alerts.loc[alerts["package"].isin(top.index), "repo"].nunique()),
        "reachable_cves": len(reachable),
        "reachable_cves_in_2plus_repos": sum(1 for r in reachable if r["repos"] >= 2),
        "max_repos_per_reachable_cve": max(r["repos"] for r in reachable),
    }
    handle("cascade", result)


if __name__ == "__main__":
    main()
