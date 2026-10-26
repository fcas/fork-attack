"""Test of proposition P5 on how maintainers handle automated dependency updates.

Article, Section "Maintainer Behavior in Dependency Updates": how each
upstream project handled the pull requests Dependabot opened in the two years
before the extraction (knowledge_extraction/dependabot_prs.py), and whether
that behavior relates to the project's dependency exposure and to its
organizational capacity.

    P5 (maintenance behavior): projects that act on automated dependency
        updates, merging Dependabot's pull requests and doing so quickly, have
        fewer known vulnerabilities in their dependencies.

Population: the repositories that declare at least one Python dependency, as
for C1. Exposure is the number of dependency findings (Dependabot and Semgrep
Supply Chain) at extraction. A pull request counts as handled when it was
merged or closed by the collection date.

Usage:
    python -m fork_attack.analyses.maintainer_behavior [--write | --check]
"""
import csv
import json
from datetime import datetime
from statistics import median

from scipy.stats import fisher_exact, mannwhitneyu, spearmanr

from fork_attack.analyses.expected import handle
from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.knowledge_graph.graph_dependabot import dependabot_python_data
from fork_attack.utils import canonical_repo_name

PULL_REQUESTS = "data/2026-10-23/dependabot_prs.json"
TOE_DATASET = "data/2026-10-23/toe_dataset.csv"
MANIFEST_DEPS = "fork_attack/repositories_manifest_deps.csv"

SSC_PER_REPO = """
FOR s IN semgrep_rules
  FOR c IN 1..1 OUTBOUND s semgrep_rules_commits
  FOR r IN 1..1 INBOUND c repositories_commits
  COLLECT repo = r._key WITH COUNT INTO n
  RETURN [repo, n]
"""


def days(a, b):
    return (datetime.fromisoformat(b.replace("Z", "+00:00")) - datetime.fromisoformat(a.replace("Z", "+00:00"))).total_seconds() / 86400


def rho(xs, ys):
    r = spearmanr(xs, ys)
    return {"n": len(xs), "rho": round(float(r.statistic), 2), "p": float(f"{r.pvalue:.2g}")}


def main():
    with open(PULL_REQUESTS, encoding="utf-8") as f:
        prs = json.load(f)
    behavior = {}
    for full_name, nodes in prs["repositories"].items():
        merged = [n for n in nodes if n.get("mergedAt")]
        behavior[canonical_repo_name(full_name.split("/")[1])] = {
            "prs": len(nodes),
            "merge_rate": len(merged) / len(nodes) if nodes else None,
            "days_to_merge": median(days(n["createdAt"], n["mergedAt"]) for n in merged) if merged else None,
        }

    db = ForkAttackGraph().db
    ssc = dict(db.aql.execute(SSC_PER_REPO))
    dependabot = dependabot_python_data["repo_name"].map(canonical_repo_name).value_counts().to_dict()
    with open(MANIFEST_DEPS, encoding="utf-8") as f:
        declaring = [r["repo_name"].lower() for r in csv.DictReader(f) if int(r["total_python_deps"] or 0) > 0]
    with open(TOE_DATASET, encoding="utf-8") as f:
        toe = {r["repo"].split("/")[1].lower(): r for r in csv.DictReader(f)}

    exposure = {k: dependabot.get(k, 0) + ssc.get(k, 0) for k in declaring}
    users = [k for k in declaring if behavior.get(k, {}).get("prs", 0) > 0]
    non_users = [k for k in declaring if k not in users]
    timed = [k for k in users if behavior[k]["days_to_merge"] is not None]
    u = mannwhitneyu([exposure[k] for k in users], [exposure[k] for k in non_users], alternative="two-sided")

    # does the behavior follow organizational capacity (TOE)?
    with_toe = [k for k in users if k in toe]
    active = [k for k in declaring if k in toe]
    table = [[sum(1 for k in active if toe[k]["active"] == a and k in users),
              sum(1 for k in active if toe[k]["active"] == a and k not in users)] for a in ("1", "0")]

    result = {
        "window": prs["window"],
        "collected_on": prs["collected_on"],
        "repositories_declaring_dependencies": len(declaring),
        "with_dependabot_prs": len(users),
        "dependabot_prs": sum(behavior[k]["prs"] for k in users),
        "median_merge_rate": round(median(behavior[k]["merge_rate"] for k in users), 2),
        "median_days_to_merge": round(median(behavior[k]["days_to_merge"] for k in timed), 1),
        "P5_exposure_users_vs_non_users": {
            "n": [len(users), len(non_users)],
            "median_exposure": [median(exposure[k] for k in users), median(exposure[k] for k in non_users)],
            "p": float(f"{u.pvalue:.2g}"),
            "rank_biserial_r": round(float(1 - 2 * u.statistic / (len(users) * len(non_users))), 2),
        },
        "P5_merge_rate_vs_exposure": rho([behavior[k]["merge_rate"] for k in users], [exposure[k] for k in users]),
        "P5_days_to_merge_vs_exposure": rho([behavior[k]["days_to_merge"] for k in timed], [exposure[k] for k in timed]),
        "capacity_contributors_vs_merge_rate": rho([int(toe[k]["contributors"]) for k in with_toe],
                                                   [behavior[k]["merge_rate"] for k in with_toe]),
        "capacity_active_vs_uses_dependabot": {
            "table_active_inactive_x_users_nonusers": table,
            "fisher_p": float(f"{fisher_exact(table).pvalue:.2g}"),
        },
    }
    handle("maintainer_behavior", result)


if __name__ == "__main__":
    main()
