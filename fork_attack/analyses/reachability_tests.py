"""Statistical association tests on the Semgrep Supply Chain findings.

Article, Section "Statistical Association Tests" (Table tab:stats_tests).

Two comparisons:
    A. within confirmed reachability: `reachable` (dataflow-traced) vs.
       `always reachable` (assigned when the only fix is upgrading);
    B. confirmed reachable (both verdicts above) vs. `unreachable`, the
       comparison research question RQ2 asks about.

Categorical variables use the Fisher-Freeman-Halton exact test by Monte Carlo
(scipy.stats.random_table, fixed seed) with Cramer's V; continuous ones use
Mann-Whitney U with the rank-biserial correlation. CVE age is the number of
days from the CVE's publication to the collection date (extraction_date()).
It is not measured to the finding's created_at, which records when Semgrep
first saw the finding on the fork and, for findings still open since an
earlier scan (October 2025), predates this study's collection.

Usage:
    python -m fork_attack.analyses.reachability_tests [--write | --check]
"""
import numpy as np
from scipy import stats

from fork_attack.analyses.expected import handle
from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
from fork_attack.utils import extraction_date

CONFIRMED = ["reachable", "always reachable"]
RESAMPLES = 200_000
SEED = 0

QUERY = """
FOR s IN semgrep_rules
  FILTER s.reachability IN ["reachable", "always reachable", "unreachable"]
  LET cve = FIRST(FOR v IN 1..1 OUTBOUND s semgrep_rules_cves RETURN v)
  RETURN {
    reach: s.reachability, severity: s.severity, cve: cve._key,
    vector: cve.cvss.vector_string, epss: cve.epss_score,
    age: cve.published ? DATE_DIFF(cve.published, @collected, "days") : null
  }
"""


def attack_vector(vector):
    if not vector:
        return None
    return next((p[3:] for p in vector.split("/") if p.startswith("AV:")), None)


def ffh(rows, row_key, col_key):
    labels_r = sorted({row_key(r) for r in rows if row_key(r) and col_key(r)})
    labels_c = sorted({col_key(r) for r in rows if row_key(r) and col_key(r)})
    table = np.array([[sum(1 for r in rows if row_key(r) == a and col_key(r) == b) for b in labels_c]
                      for a in labels_r])
    n = int(table.sum())
    expected = np.outer(table.sum(1), table.sum(0)) / n
    observed = (((table - expected) ** 2) / expected).sum()
    sims = stats.random_table(table.sum(1), table.sum(0), seed=SEED).rvs(RESAMPLES)
    simulated = (((sims - expected) ** 2) / expected).sum(axis=(1, 2))
    p = (np.sum(simulated >= observed - 1e-12) + 1) / (RESAMPLES + 1)
    v = np.sqrt(observed / (n * (min(table.shape) - 1)))
    return {"test": "FFH", "n": n, "p": round(float(p), 4), "cramers_v": round(float(v), 2),
            "rows": labels_r, "cols": labels_c, "table": table.tolist()}


def mann_whitney(a, b):
    a = [x for x in a if x is not None]
    b = [x for x in b if x is not None]
    u, p = stats.mannwhitneyu(a, b, alternative="two-sided")
    return {"test": "Mann-Whitney", "n": len(a) + len(b), "p": float(f"{p:.2g}"),
            "rank_biserial_r": round(float(1 - 2 * u / (len(a) * len(b))), 2),
            "medians": [float(np.median(a)), float(np.median(b))]}


def main():
    rows = list(ForkAttackGraph().db.aql.execute(QUERY, bind_vars={"collected": extraction_date()}))
    confirmed = [r for r in rows if r["reach"] in CONFIRMED]
    unreachable = [r for r in rows if r["reach"] == "unreachable"]
    group = lambda r: "confirmed" if r["reach"] in CONFIRMED else "unreachable"

    # attack vector within confirmed reachability is counted per distinct CVE,
    # since one CVE backs several findings
    by_cve = {}
    for r in confirmed:
        if r["cve"]:
            by_cve.setdefault(r["cve"], {"verdicts": set(), "vector": r["vector"]})["verdicts"].add(r["reach"])
    cves = [{"reach": next(iter(v["verdicts"])) if len(v["verdicts"]) == 1 else "both", "vector": v["vector"]}
            for v in by_cve.values()]

    result = {
        "A_reachable_vs_always_reachable": {
            "severity": ffh(confirmed, lambda r: r["reach"], lambda r: r["severity"]),
            "attack_vector_distinct_cves": ffh(cves, lambda r: r["reach"], lambda r: attack_vector(r["vector"])),
            "cve_age_days": mann_whitney([r["age"] for r in confirmed if r["reach"] == "reachable"],
                                         [r["age"] for r in confirmed if r["reach"] == "always reachable"]),
            "epss": mann_whitney([r["epss"] for r in confirmed if r["reach"] == "reachable"],
                                 [r["epss"] for r in confirmed if r["reach"] == "always reachable"]),
        },
        "B_confirmed_vs_unreachable": {
            "severity": ffh(confirmed + unreachable, group, lambda r: r["severity"]),
            "attack_vector": ffh(confirmed + unreachable, group, lambda r: attack_vector(r["vector"])),
            "cve_age_days": mann_whitney([r["age"] for r in confirmed], [r["age"] for r in unreachable]),
            "epss": mann_whitney([r["epss"] for r in confirmed], [r["epss"] for r in unreachable]),
        },
        "C_confirmed_attack_vector_x_severity": ffh(
            confirmed, lambda r: r["severity"], lambda r: attack_vector(r["vector"])),
    }
    handle("reachability_tests", result)


if __name__ == "__main__":
    main()
