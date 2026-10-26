"""TOE (Technology-Organization-Environment) analysis of disclosure practices.

Unit of analysis: each upstream repository with findings, seen as an open-source
organization. Dependent variables: adoption of GitHub Private Vulnerability
Reporting (PVR), of a security policy (SECURITY.md), of any formal channel, and
whether a project member reacted to the public notification. Independent
variables: organization (contributors, owner type, activity), environment
(repositories that depend on it, PyPI downloads) and technology (known CVEs in
dependencies, number of findings).

Read-only: GitHub GraphQL for owner type and security policy, REST for issue
reactions. Writes data/<date>/toe_dataset.csv and prints the tests.

Usage (needs statsmodels, pandas, scipy):
    GITHUB_TOKEN=$(gh auth token) FORKS_DIR=../forks python -m fork_attack.toe_analysis
"""
import csv
import datetime as dt
import glob
import json
import math
import os
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pandas as pd
import statsmodels.api as sm
from scipy.stats import fisher_exact, mannwhitneyu

from fork_attack import security_issues as si

DATA = Path(__file__).resolve().parent.parent / "data"
MEMBER = ("MEMBER", "OWNER", "COLLABORATOR")


def gh_json(*args):
    r = subprocess.run(["gh", "api", *args], capture_output=True, text=True)
    return json.loads(r.stdout) if r.returncode == 0 and r.stdout else None


def graphql_meta(repos):
    out = {}
    for i in range(0, len(repos), 40):
        chunk = repos[i:i + 40]
        q = "query{" + " ".join(
            f'r{j}: repository(owner:"{r.split("/")[0]}", name:"{r.split("/")[1]}")'
            "{isSecurityPolicyEnabled owner{__typename}}" for j, r in enumerate(chunk)) + "}"
        for attempt in range(5):
            d = (gh_json("graphql", "-f", f"query={q}") or {}).get("data") or {}
            if all(d.get(f"r{j}") for j in range(len(chunk))):
                break
            time.sleep(10 * (attempt + 1))
        else:
            raise RuntimeError(f"GraphQL failed for {chunk[0]}..{chunk[-1]}")
        for j, r in enumerate(chunk):
            out[r] = d.get(f"r{j}") or {}
    return out


def member_reacted(url, reporter):
    own, repo, _, n = url.split("/")[-4:]
    for c in gh_json(f"repos/{own}/{repo}/issues/{n}/comments") or []:
        if c["author_association"] in MEMBER and c["user"]["login"] != reporter:
            return 1
    for e in gh_json(f"repos/{own}/{repo}/issues/{n}/events") or []:
        if e["event"] == "closed" and e.get("actor") and e["actor"]["login"] != reporter and e["actor"]["type"] != "Bot":
            return 1
    return 0


def build():
    snap = si.latest_dir("*_dependabot_alerts.json")
    findings = si.collect(snap, si.latest_dir("semgrep_findings.json") / "semgrep_findings.json",
                          si.latest_dir("secret_scanning_alerts.json") / "secret_scanning_alerts.json", True)
    pop = {r["repo"]: r for r in csv.DictReader(open(sorted(glob.glob(str(DATA / "*/repo_popularity.csv")))[-1]))}
    repos = sorted(findings)
    meta = graphql_meta(repos)
    rows = []
    issue_urls = {}
    for full in repos:
        m = si.read_meta(full)
        f = findings[full]
        p = pop.get(full, {})
        url = m.get("url", "") if "/issues/" in m.get("url", "") else m.get("public_issue", "").replace(" (closed)", "")
        if "/issues/" in url:
            issue_urls[full] = url
        rows.append({
            "repo": full,
            "archived": int(p.get("status") == "archived" or m.get("channel") == "archived"),
            "pvr": int(m.get("channel") == "private"),
            "security_md": int(bool(meta[full].get("isSecurityPolicyEnabled"))),
            "org_owner": int((meta[full].get("owner") or {}).get("__typename") == "Organization"),
            "active": int(p.get("status") == "active"),
            "contributors": int(p.get("contributors") or 0),
            "used_by": int(p.get("used_by") or 0),
            "downloads": int(p.get("downloads_last_month") or 0),
            "stars": int(p.get("stars") or 0),
            "has_cve": int(bool(f["dependabot"] or f["ssc"])),
            "n_findings": len(f["codeql"]) + len(f["dependabot"]) + len(f["ssc"]) + f["secrets"],
            "public_issue": int(full in issue_urls),
        })
    # The account that opened the issues (the token's owner) is not a reaction from the project.
    reporter = (gh_json("user") or {}).get("login")
    with ThreadPoolExecutor(12) as ex:
        reacted = dict(zip(issue_urls, ex.map(lambda u: member_reacted(u, reporter), issue_urls.values())))
    for r in rows:
        r["member_reacted"] = reacted.get(r["repo"], "")
        r["formal_channel"] = int(r["pvr"] or r["security_md"])
    out = DATA / dt.date.today().isoformat() / "toe_dataset.csv"
    out.parent.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(rows).to_csv(out, index=False)
    print(f"{len(rows)} repositories -> {out}")
    return pd.DataFrame(rows)


def logit(df, y, xs):
    X = sm.add_constant(df[xs].astype(float))
    res = sm.Logit(df[y].astype(float), X).fit(disp=0)
    ci = res.conf_int()
    print(f"\nLogit {y} (n={len(df)}, pseudo-R2={res.prsquared:.3f}, LLR p={res.llr_pvalue:.4f})")
    for x in xs:
        print(f"  {x:16s} OR={math.exp(res.params[x]):6.2f}  95% CI [{math.exp(ci.loc[x, 0]):.2f}, "
              f"{math.exp(ci.loc[x, 1]):.2f}]  p={res.pvalues[x]:.4f}")


def bivariate(df, y, xs_cont, xs_bin):
    print(f"\nBivariate: {y} (n={len(df)}, adopters={int(df[y].sum())})")
    for x in xs_cont:
        a, b = df[df[y] == 1][x], df[df[y] == 0][x]
        print(f"  {x:16s} median {a.median():>10.0f} vs {b.median():>10.0f}  Mann-Whitney p={mannwhitneyu(a, b).pvalue:.4f}")
    for x in xs_bin:
        t = pd.crosstab(df[x], df[y]).reindex(index=[0, 1], columns=[0, 1], fill_value=0)
        rate1 = t.loc[1, 1] / max(t.loc[1].sum(), 1)
        rate0 = t.loc[0, 1] / max(t.loc[0].sum(), 1)
        print(f"  {x:16s} rate {rate1:.1%} (x=1) vs {rate0:.1%} (x=0)  Fisher p={fisher_exact(t.values).pvalue:.4f}")


def main():
    df = build()
    df = df[df.archived == 0].copy()
    for c in ("contributors", "used_by", "downloads", "n_findings", "stars"):
        df[f"log_{c}"] = df[c].map(math.log1p)
    xs = ["log_contributors", "org_owner", "active", "log_used_by", "log_downloads", "has_cve", "log_n_findings"]
    for y in ("pvr", "security_md", "formal_channel"):
        bivariate(df, y, ["contributors", "used_by", "downloads", "n_findings"], ["org_owner", "active", "has_cve"])
        logit(df, y, xs)
    pub = df[df.public_issue == 1].copy()
    pub["member_reacted"] = pub["member_reacted"].astype(int)
    bivariate(pub, "member_reacted", ["contributors", "used_by", "downloads", "n_findings"], ["org_owner", "active", "has_cve"])
    print("\n(member_reacted has few events; logistic regression not fitted)")


if __name__ == "__main__":
    main()
