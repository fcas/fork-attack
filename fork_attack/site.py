"""Data for the project's interactive GitHub Pages site (index.html + site/).

Collects, from the frozen dataset and the supplementary files, everything the
page displays into site/data.json, so the page is fully static:

  corpus        per-repository metrics (supplementary/corpus.md sources)
  cwe           CWE hierarchy occurrence counts (all_definitions_agg.csv)
  reachability  Semgrep Supply Chain verdicts, CVE age, and the detailed
                tables of supplementary/*.md (OWASP, EPSS, CAPEC, ATT&CK)
  tests         frozen statistical results (expected_analyses.json)
  funnel        raw and filtered alerts per source, for the triage funnel
  locations     CodeQL findings by code location (library, tests, examples,
                docs, build), per severity, repository, and query
  readiness     disclosure readiness by segment (TOE dataset)
  campaign      the disclosure campaign day by day (aggregated)

With --ckg, it instead exports the whole knowledge graph to site/ckg.json
for the graph explorer tab (requires the ArangoDB graph, e.g. the
reproducibility container: docker compose up arangodb, port 8530).

With --assess, it writes site/assess.json for the "Assess a library" tab: for
every corpus library, the technical side from the knowledge graph
(queries/aql_library_assessment.aql: Semgrep Supply Chain verdicts and the
confirmed-reachable CVEs with severity, EPSS, attack vector, and the attack
patterns and techniques they lead to) and the governance side from the TOE
dataset (private vulnerability reporting, security policy, activity), with the
verdict that combines them (see verdict()). It also requires the ArangoDB graph.

With --findings, it writes site/findings.json for the report generator and
the exposure curve: every CodeQL finding the article counts, with its code
location, every Semgrep Supply Chain finding of the graph, with Semgrep's
reachability verdict, and the age of the CVEs behind the confirmed-reachable
ones (see findings()). It also requires the ArangoDB graph.

With --standalone, it builds explorer.html: the same page in a single file,
with styles, scripts, libraries, and the JSON files inlined, so it works when
opened locally or served from the anonymized mirror without other requests.

Usage:
    python -m fork_attack.site [--ckg | --assess | --findings | --standalone]
"""
import ast
import csv
import json
import re
import sys
from pathlib import Path

from fork_attack.corpus_table import ADDED, OPEN_ITEMS, POPULARITY
from fork_attack.utils import extraction_date

OUT = Path("site/data.json")
# Output of queries/aql_cve_age.aql on the frozen graph (bind @collected = extraction date).
CVE_AGE = {"<30 days": 5, "30-90 days": 38, "90 days-1 year": 51, "1-3 years": 29, "3-5 years": 65,
           ">5 years": 14}
# Maintainer responses, only as the article reports them: aggregated, without
# projects, people, or quotes (article, Section "Disclosure Channels ...").
RESPONSES = {
    "polarity": {"Project members (13 comments)": {"Positive": 3, "Neutral": 6, "Negative": 4},
                 "Community members (3 comments)": {"Positive": 3, "Neutral": 0, "Negative": 0}},
    "silent": {"Closed without comment": 4, "Deleted": 1, "Automatic replies": 4},
    "transitions": [["Neutral or negative", "Positive", 2], ["Neutral", "Negative", 1]],
    "categories": [
        ["Engagement with the content", "The maintainer checked the alerts and discussed false positives or scope."],
        ["Requests for actionability", "The maintainer asked for itemized alerts, locations, and what an attacker controls."],
        ["Dismissal of known, by-design risks", "The behavior was documented as unsafe by design or outside the threat model."],
        ["Procedural rejection", "The report used the wrong channel or bundled many findings instead of one."],
    ],
    "reaction": {"public_issues": 150, "any_reaction": 14, "member_reaction": 11, "median_hours_any": 7.6,
                 "median_hours_member": 5.5, "iqr_hours_member": [1.8, 17.7], "private_sent": 30, "private_reaction": 2},
    "private_outcomes": {"In triage": 44, "Closed": 6, "Accepted, fixed, and published as an advisory": 1},
    "p4": {"active_reacting_pct": 18.0, "inactive_reacting_pct": 0.0, "median_contributors": [124, 20]},
}
# Channel census of the 216 repositories with findings (article, disclosure results table).
CHANNELS = [["Private vulnerability report", 50], ["Public issue", 145],
            ["E-mail, intermediary, or external platform", 10], ["None: policy names a disabled channel", 1],
            ["None: issues and private reporting disabled", 3], ["None: archived", 7]]
# The disclosure campaign day by day, from the GitHub API (checked on October 27, 2026), aggregated:
# notifications sent through GitHub (public issues, including the ones later redirected to the
# channel the security policy names; private vulnerability reports) and the day of the first human
# reaction to each one (a project member's comment or closure, a community member's comment, or a
# maintainer closing or accepting a private report). Bots and automatic replies are left out, and so
# are e-mails, whose replies carry no timestamp in the dataset.
CAMPAIGN = {
    "checked": "2026-10-27",
    "days": ["2026-10-21", "2026-10-22", "2026-10-23", "2026-10-24", "2026-10-25", "2026-10-26", "2026-10-27"],
    "sent": {"Public issue": [93, 57, 0, 0, 0, 0, 0], "Private vulnerability report": [10, 20, 11, 10, 0, 0, 0]},
    "reactions": {"Project member, public issue": [2, 9, 3, 0, 0, 0, 0],
                  "Community member, public issue": [1, 1, 0, 0, 0, 0, 0],
                  "Maintainer, private report": [0, 1, 4, 0, 0, 2, 0]},
}
# Raw and filtered alerts per source (article, raw vs. filtered extraction table), the top of the
# triage funnel; the 21,939 filtered findings are their sum.
ALERTS = {"CodeQL": [10318, 9062], "Dependabot": [16487, 6496], "Semgrep Supply Chain": [15306, 4242],
          "Semgrep SAST": [13744, 2139]}
# Findings a maintainer confirmed as real vulnerabilities (a path traversal in a CI script, fixed and
# published as a low-severity advisory).
MAINTAINER_CONFIRMED = 1
# Citation of the study, shown on the "Data & ethics" tab. Left empty while the article is under
# double-blind review, since it would identify the authors.
CITATION = None

# Where a CodeQL finding sits in the repository, from its path. Only "library" code ships to the
# users of the package; the other places were the ones maintainers most often set aside as outside
# their threat model (test suites, examples, documentation builds, CI and release tooling).
CODE_LOCATIONS = {
    "tests": re.compile(r"/(tests?|testing|test_utils)/|/test_[^/]*\.py$|_test\.py$|/conftest\.py$"),
    "examples": re.compile(r"/(examples?|samples?|tutorials?|notebooks?|demos?|recipes|cookbook)/"),
    "docs": re.compile(r"/(docs?|documentation|doc_?src)/"),
    "build": re.compile(r"/(\.github|ci|\.ci|scripts?|tools?|dev|benchmarks?|asv_bench|build_tools|_build_utils|release)/"
                        r"|^/setup\.py$|/(noxfile|tasks|fabfile)\.py$"),
}


def code_location(path):
    """library, tests, examples, docs, or build (CI, release, and developer tooling)."""
    path = "/" + str(path).lower()
    return next((name for name, pattern in CODE_LOCATIONS.items() if pattern.search(path)), "library")


def codeql_findings():
    """The CodeQL findings the article counts (9,062): Python analysis of this study's workflow, still open."""
    import pandas as pd
    data = pd.read_csv(f"data/{extraction_date()}/code_analysis_result.csv", low_memory=False)
    data = data.loc[(data["most_recent_instance.category"] == "/language:python")
                    & (data["most_recent_instance.analysis_key"] == ".github/workflows/codeql.yml:analyze")
                    & (data["state"] == "open")].copy()
    data["where"] = data["most_recent_instance.location.path"].map(code_location)
    data["cwes"] = data["rule.tags"].map(lambda tags: sorted({int(t.split("-")[-1]) for t in re.findall(
        r"external/cwe/cwe-\d+", str(tags))}))
    return data


def short_names():
    """Corpus repository by its lower-case short name, the key the scans and the graph use."""
    return {c["repo"].split("/")[1].lower(): c["repo"] for c in corpus()}


def locations():
    """CodeQL findings by code location: per severity, per repository, and per query (with its CWEs)."""
    data, names = codeql_findings(), short_names()
    by_severity = {w: {s: int(n) for s, n in g["rule.security_severity_level"].value_counts().items()}
                   for w, g in data.groupby("where")}
    by_repo = {}
    for (repo, where), n in data.groupby(["repo_name", "where"]).size().items():
        full = names.get(str(repo).lower())
        if full:
            by_repo.setdefault(full, {})[where] = int(n)
    by_rule = []
    for rule, g in data.groupby("rule.id"):
        by_rule.append({"id": rule, "name": g["rule.description"].iloc[0], "cwes": g["cwes"].iloc[0],
                        "where": {w: int(n) for w, n in g["where"].value_counts().items()}})
    by_rule.sort(key=lambda r: -sum(r["where"].values()))
    return {"total": len(data), "by_severity": by_severity, "by_repo": by_repo, "by_rule": by_rule}


def readiness():
    """Disclosure readiness of the non-archived repositories with findings (TOE dataset), overall and by segment."""
    with open(TOE_DATASET, encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f) if r["archived"] != "1"]  # the article's 207 non-archived repositories
    downloads = sorted(number(r["downloads"]) for r in rows)
    median_downloads = downloads[len(downloads) // 2]

    def share(group):
        notified = [r for r in group if r["public_issue"] == "1"]
        pct = lambda items, key: round(100 * sum(r[key] == "1" for r in items) / len(items), 1) if items else None
        return {"n": len(group), "pvr": pct(group, "pvr"), "security_md": pct(group, "security_md"),
                "formal_channel": pct(group, "formal_channel"), "notified": len(notified),
                "member_reacted": pct(notified, "member_reacted")}
    segments = [
        ["All non-archived repositories with findings", rows],
        ["Owned by an organization", [r for r in rows if r["org_owner"] == "1"]],
        ["Owned by a personal account", [r for r in rows if r["org_owner"] != "1"]],
        ["Active (commit in the last year)", [r for r in rows if r["active"] == "1"]],
        ["Inactive (no commit in the last year)", [r for r in rows if r["active"] != "1"]],
        ["Downloads above the median", [r for r in rows if number(r["downloads"]) > median_downloads]],
        ["Downloads at or below the median", [r for r in rows if number(r["downloads"]) <= median_downloads]],
        ["Known CVE in a dependency", [r for r in rows if r["has_cve"] == "1"]],
        ["No known CVE in a dependency", [r for r in rows if r["has_cve"] != "1"]],
    ]
    return {"source": TOE_DATASET, "segments": [[name, share(group)] for name, group in segments]}


def findings():
    """Per-finding records for the report generator and the exposure curve (site/findings.json).

    CodeQL findings (the article's 9,062, with their code location) and the Semgrep Supply Chain
    findings of the knowledge graph (with Semgrep's reachability verdict, the vulnerable package, the
    fixed version, and the place in the code that reaches it), plus the age at collection of the CVEs
    behind the confirmed-reachable findings (queries/aql_cve_age.aql, unbucketed). Requires the graph.
    """
    from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
    db = ForkAttackGraph().db
    names = short_names()
    repos, index, rules = [], {}, {}

    def repo_index(full):
        if full not in index:
            index[full] = len(repos)
            repos.append(full)
        return index[full]

    codeql = []
    for _, r in codeql_findings().iterrows():
        full = names.get(str(r["repo_name"]).lower())
        if not full:
            continue
        rule = r["rule.id"]
        rules.setdefault(rule, {"name": r["rule.description"], "cwes": r["cwes"]})
        codeql.append([repo_index(full), rule, r["rule.security_severity_level"], r["most_recent_instance.location.path"],
                       int(number(r["most_recent_instance.location.start_line"])), r["where"]])

    query = """FOR d IN semgrep_rules
        RETURN {repo: d.repository.name, id: d.vulnerability_identifier, reach: d.reachability, severity: d.severity,
                path: d.location.file_path, line: d.location.line, message: d.rule_message, cwes: d.cwe_ids,
                fix: d.fix_recommendations}"""
    ssc, advisories = [], {}
    for d in db.aql.execute(query, batch_size=5000):
        full = names.get((d["repo"] or "").rsplit("/", 1)[-1].lower())
        if not full:
            continue
        vuln = d["id"] or "unidentified"
        advisories.setdefault(vuln, {"message": d["message"], "cwes": d["cwes"] or []})
        package = re.search(r"Affected versions of (\S+)", d["message"] or "")
        fix = next((f"{f['package']} {f['version']}" for f in d["fix"] or [] if f.get("version")), None)
        ssc.append([repo_index(full), vuln, d["reach"], d["severity"], d["path"], d["line"],
                    package.group(1) if package else None, fix, code_location(d["path"])])

    ages = sorted(db.aql.execute("""FOR d IN semgrep_rules FILTER d.reachability IN ["reachable", "always reachable"]
        FOR cve IN 1..1 OUTBOUND d semgrep_rules_cves FILTER cve.published != null
        RETURN DATE_DIFF(cve.published, @collected, "days")""", bind_vars={"collected": extraction_date()}))
    out = Path("site/findings.json")
    out.write_text(json.dumps({"extraction": extraction_date(), "repos": repos, "rules": rules, "codeql": codeql,
                               "advisories": advisories, "ssc": ssc, "reachable_cve_ages": ages},
                              separators=(",", ":")), encoding="utf-8")
    print(f"wrote {out}: {len(codeql)} CodeQL and {len(ssc)} Semgrep Supply Chain findings, "
          f"{len(ages)} reachable CVE ages ({out.stat().st_size // 1024} KiB)")


def number(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def corpus():
    with open(OPEN_ITEMS, encoding="utf-8") as f:
        items = json.load(f)
    with open(POPULARITY, encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    return [{"repo": r["repo"], "origin": "added" if r["repo"] in ADDED else "list", "status": r["status"],
             "last_commit": r["last_commit"], "days": int(number(r["days_since_commit"])),
             "stars": int(number(r["stars"])), "forks": int(number(r["forks"])),
             "watchers": int(number(r["watchers"])), "contributors": int(number(r["contributors"])),
             "dependents": int(number(r["used_by"])), "package": r["pypi_package"],
             "downloads": int(number(r["downloads_last_month"])),
             "issues": items[r["repo"]]["issues"], "prs": items[r["repo"]]["prs"]} for r in rows]


def cwe():
    totals = {}
    with open(f"data/{extraction_date()}/all_definitions_agg.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            key = (r["type"], int(r["id"]), r["description"])
            totals[key] = totals.get(key, 0) + int(r["cwe_counts"])
    levels = {}
    for level in ["pillar", "category", "class", "base", "variant", "view"]:
        rows = sorted(((i, d, n) for (t, i, d), n in totals.items() if t == level), key=lambda x: -x[2])
        levels[level] = {"distinct": len(rows), "occurrences": sum(n for _, _, n in rows),
                         "top": [{"id": i, "name": d, "count": n} for i, d, n in rows[:25]]}
    return levels


def markdown_table(name):
    text = Path(f"supplementary/{name}.md").read_text(encoding="utf-8")
    lines = [l for l in text.splitlines() if l.startswith("|")]
    split = lambda l: [c.strip() for c in l.strip().strip("|").split("|")]
    header, body = split(lines[0]), [split(l) for l in lines[2:]]
    title = re.search(r"^## (.+)$", text, re.M).group(1)
    return {"title": title, "columns": header, "rows": body}


def label(collection, doc):
    """Short display label and the attributes shown when a node is selected."""
    def first(*keys):
        return next((doc[k] for k in keys if doc.get(k) not in (None, "", "None")), None)
    key = doc["_key"]
    info = {}
    if collection == "cwes":
        info = {"type": doc.get("type"), "name": doc.get("description")}
    elif collection == "cves":
        cvss = doc.get("cvss") or {}
        if isinstance(cvss, str):  # stored as the repr of a dict by the NVD loader
            try:
                cvss = ast.literal_eval(cvss)
            except (ValueError, SyntaxError):
                cvss = {}
        info = {"cvss": cvss.get("base_score"), "severity": cvss.get("base_severity"),
                "vector": cvss.get("vector_string"), "epss": doc.get("epss_score"), "published": doc.get("published")}
    elif collection in ("capecs", "attack_techniques"):
        info = {"name": doc.get("name"), "likelihood": doc.get("likelihood_of_attack"),
                "severity": doc.get("typical_severity"), "tactics": doc.get("tactics")}
    elif collection == "github_security_advisories":
        info = {"summary": doc.get("summary"), "severity": doc.get("severity"), "package": doc.get("package.name")}
    elif collection == "semgrep_rules":
        info = {"vulnerability": doc.get("vulnerability_identifier"), "reachability": doc.get("reachability"),
                "severity": doc.get("severity")}
        key = f"{doc.get('vulnerability_identifier') or 'SSC'} ({doc.get('reachability')})"
    elif collection == "semgrep_sast_rules":
        info = {"rule": doc.get("rule_id"), "severity": doc.get("severity")}
        key = doc.get("rule_id", key).split(".")[-1]
    elif collection == "codeql_rules":
        info = {"rule": doc.get("id"), "severity": doc.get("security_severity_level"),
                "description": doc.get("description")}
        key = doc.get("id", key)
    elif collection == "commits":
        key = key[:10]
    elif collection == "owasp":
        info = {"category": doc.get("category")}
        key = first("id") or key
    elif collection == "cpes":
        key = key.replace("cpe:2.3:", "")
    info = {k: (str(v)[:160] if v is not None else None) for k, v in info.items() if v not in (None, "", "None")}
    return key, info


def ckg():
    """The whole knowledge graph, compact: nodes [class, label, info] and edges [source, target, relation]."""
    from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
    db = ForkAttackGraph().db
    collections = [c for c in db.collections() if not c["system"]]
    vertex = sorted(c["name"] for c in collections if c["type"] == "document")
    edge = sorted(c["name"] for c in collections if c["type"] == "edge")
    index, nodes = {}, []
    for ci, c in enumerate(vertex):
        for doc in db.aql.execute(f"FOR d IN {c} RETURN d", batch_size=5000):
            index[doc["_id"]] = len(nodes)
            text, info = label(c, doc)
            nodes.append([ci, text, info])
    edges = []
    for ei, c in enumerate(edge):
        for e in db.aql.execute(f"FOR e IN {c} RETURN [e._from, e._to]", batch_size=10000):
            if e[0] in index and e[1] in index:
                edges.append([index[e[0]], index[e[1]], ei])
    data = {"classes": vertex, "relations": edge, "nodes": nodes, "edges": edges}
    out = Path("site/ckg.json")
    out.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {out}: {len(nodes)} nodes, {len(edges)} edges ({out.stat().st_size // 1024} KiB)")


# Governance signals of the repositories with findings (fork_attack/toe_analysis.py).
TOE_DATASET = "data/2026-10-23/toe_dataset.csv"
AV = {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"}


def verdict(reachable_cves, active, archived, channel):
    """Combines the technical and the governance side of a library, as in the article's illustration.

    `channel` is True when the project accepts private vulnerability reports or
    publishes a security policy, False when it does neither, and None when it was
    not checked (the repository had no findings to report). A project is ready
    to act on security reports when it is active, not archived, and has not been
    found without a channel.

        mitigate  confirmed-reachable CVEs and a project not ready to act on them:
                  the adopter should plan to track and mitigate them itself;
        monitor   confirmed-reachable CVEs in a ready project, or none in a project
                  that is not ready: adopt, but follow the library's advisories;
        lower     no confirmed-reachable CVE and a ready project.
    """
    ready = active and not archived and channel is not False
    if reachable_cves and not ready:
        return "mitigate"
    if reachable_cves or not ready:
        return "monitor"
    return "lower"


def assess_libraries():
    """Technical and governance sides of every corpus library, with its verdict.

    Shared by the site's "Assess a library" tab (assess()) and by the
    reproducibility check of the numbers the article reports from it
    (fork_attack/analyses/library_assessment.py).
    """
    from fork_attack.knowledge_graph.fork_attack_graph import ForkAttackGraph
    query = "\n".join(line for line in Path("queries/aql_library_assessment.aql").read_text(encoding="utf-8").splitlines()
                      if not line.lstrip().startswith("//"))
    graph = {r["repo"]: r for r in ForkAttackGraph().db.aql.execute(query)}
    with open(TOE_DATASET, encoding="utf-8") as f:
        toe = {r["repo"]: r for r in csv.DictReader(f)}
    libraries = []
    for c in corpus():
        g = graph.get(c["repo"].split("/")[1].lower(), {"findings": 0, "verdicts": {}, "cves": []})
        t = toe.get(c["repo"])
        pvr = security_md = None
        if t:
            pvr, security_md = t["pvr"] == "1", t["security_md"] == "1"
        archived = c["status"] == "archived" or bool(t and t["archived"] == "1")
        channel = None if t is None else (pvr or security_md)
        cves = [{"id": v["id"], "cvss": v["cvss"], "severity": (v["severity"] or "").lower() or None,
                 "epss": v["epss"], "vector": AV.get(dict(p.split(":", 1) for p in (v["vector"] or "").split("/")
                                                         if ":" in p).get("AV")),
                 "capec": v["n_capec"], "attack": v["n_attack"]} for v in g["cves"]]
        libraries.append({
            "repo": c["repo"], "package": c["package"], "status": c["status"], "days": c["days"],
            "contributors": c["contributors"], "dependents": c["dependents"], "downloads": c["downloads"],
            "pvr": pvr, "security_md": security_md, "findings": g["findings"], "verdicts": g["verdicts"],
            "cves": cves, "verdict": verdict(len(cves), c["status"] == "active", archived, channel),
        })
    return libraries


def assess():
    """Per-library assessment for the site's "Assess a library" tab (site/assess.json)."""
    libraries = assess_libraries()
    out = Path("site/assess.json")
    out.write_text(json.dumps({"extraction": extraction_date(), "corpus_metrics": POPULARITY.split("/")[1],
                               "libraries": libraries}, separators=(",", ":")), encoding="utf-8")
    counts = {k: sum(lib["verdict"] == k for lib in libraries) for k in ("lower", "monitor", "mitigate")}
    print(f"wrote {out}: {len(libraries)} libraries, {counts}")


def standalone():
    page = Path("index.html").read_text(encoding="utf-8")
    css = Path("site/style.css").read_text(encoding="utf-8")
    page = re.sub(r'<link rel="stylesheet" href="site/style\.css(\?[^"]*)?">', lambda m: f"<style>\n{css}</style>", page)

    def inline_json(name, var):
        text = Path(f"site/{name}").read_text(encoding="utf-8").replace("</", "<\\/")
        return f"<script>window.{var} = {text};</script>"

    data = "\n  ".join([inline_json("data.json", "__DATA__"), inline_json("ckg.json", "__CKG__"),
                        inline_json("supply.json", "__SUPPLY__"), inline_json("assess.json", "__ASSESS__"),
                        inline_json("findings.json", "__FINDINGS__")])

    def script(match):
        js = Path(match.group(1)).read_text(encoding="utf-8")
        return f"<script>\n{js}\n</script>"

    # Inline scripts run in document order; app.js boots on DOMContentLoaded-independent code, so put it last.
    page = re.sub(r'<script src="(site/[^"?]+)(?:\?[^"]*)?" defer></script>', script, page)
    page = page.replace("</body>", f"  {data}\n</body>")
    # Move the inlined scripts after the data and the markup they use.
    scripts = re.findall(r"<script>\n.*?\n</script>", page, flags=re.S)
    for block in scripts:
        page = page.replace(block, "", 1)
    page = page.replace("</body>", "\n".join(scripts) + "\n</body>")
    page = page.replace("A single-file version is in <code>explorer.html</code>.", "Single-file version.")
    Path("explorer.html").write_text(page, encoding="utf-8")
    print(f"wrote explorer.html ({Path('explorer.html').stat().st_size // 1024} KiB)")


def main():
    if "--ckg" in sys.argv:
        ckg()
        return
    if "--assess" in sys.argv:
        assess()
        return
    if "--standalone" in sys.argv:
        standalone()
        return
    if "--findings" in sys.argv:
        findings()
        return
    with open(f"data/{extraction_date()}/expected_counts.json", encoding="utf-8") as f:
        counts = json.load(f)
    with open(f"data/{extraction_date()}/expected_analyses.json", encoding="utf-8") as f:
        analyses = json.load(f)
    data = {
        "meta": {"extraction": extraction_date(), "corpus_metrics": POPULARITY.split("/")[1],
                 "nodes": 8046, "edges": 30214, "citation": CITATION},
        "corpus": corpus(),
        "cwe": cwe(),
        "funnel": {"alerts": ALERTS, "maintainer_confirmed": MAINTAINER_CONFIRMED},
        "locations": locations(),
        "readiness": readiness(),
        "campaign": CAMPAIGN,
        "reachability": {
            "verdicts": counts["derived"]["semgrep_ssc_by_reachability"],
            "cve_age": CVE_AGE,
            "tables": {name: markdown_table(name) for name in
                       ["owasp_reachable", "epss_top10", "reachable_capec", "reachable_attack",
                        "reachable_cves_by_repository"]},
        },
        "channels": CHANNELS,
        "responses": RESPONSES,
        "tests": analyses,
    }
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {OUT} ({OUT.stat().st_size // 1024} KiB)")


if __name__ == "__main__":
    main()
