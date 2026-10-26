"""Notify upstream maintainers about the static-analysis findings of this study.

Default is a dry run: one Markdown record per upstream repository with
findings is written to blind-review/issues/<owner>__<repo>.md and nothing is sent.
--submit sends the reports through the repository itself: GitHub Private
Vulnerability Reporting (PVR) when enabled, otherwise a public issue. A channel
outside GitHub (e-mail, HackerOne, Tidelift) is used only when the repository's
security policy explicitly asks for it (POLICY_CHANNELS); those reports are never
sent by this script, only written as drafts for manual sending
(blind-review/issues/private/<same folder as the record>/<repo>.txt).

Public issues never include file paths, line numbers, CVE-per-file details or
anything about secrets; those appear only in private reports.

Env: GITHUB_TOKEN (submit/online checks), FORKS_DIR (provenance filter).
"""
import argparse
import ast
import collections
import datetime as dt
import json
import os
import re
import sys
import time
from pathlib import Path

import requests

from fork_attack.settings import repositories
from fork_attack.utils import canonical_repo_name, has_provenance

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
ISSUES = ROOT / "blind-review" / "issues"
TEMPLATE = ISSUES / "TEMPLATE.md"
# Private messages (PVR / e-mail) hold file paths and other sensitive details: never versioned
# (blind-review/ is in .gitignore, as are all the records while the article is under double-blind review).
PRIVATE_DIR = ISSUES / "private"
API = "https://api.github.com"
# Sender of the e-mail drafts; kept out of the code during double-blind review.
SENDER = os.environ.get("SENDER", "")
LOGS_DIR = PRIVATE_DIR / "logs"
SEVERITIES = ["critical", "high", "medium", "low"]
# Same filters as the thesis corpus (time_machine.py): Python-only CodeQL alerts
# raised by this study's own workflow, pip-only Dependabot alerts, both open
# and with provenance in the fork's current tree.
OWN_CODEQL_WORKFLOW = ".github/workflows/codeql.yml:analyze"


def latest_dir(pattern):
    dirs = sorted(d for d in DATA.iterdir() if d.is_dir() and list(d.glob(pattern)))
    if not dirs:
        sys.exit(f"no snapshot under {DATA} contains {pattern}")
    return dirs[-1]


def load_json(path):
    return json.loads(path.read_text()) if path.exists() else []


def upstreams():
    out = {}
    for url, _branch, _flag in repositories:
        full = url.replace("https://github.com/", "").strip("/")
        out[full.split("/")[1]] = full
    return out


def provenance(check, name, path):
    return has_provenance(canonical_repo_name(name), path) if check else True


def collect(snapshot, semgrep_file, secrets_file, check_provenance):
    # Same filters as knowledge_graph/graph_semgrep.py (pypi, open, provenance),
    # deduplicated by (rule, commit) like the graph's semgrep_rules keys.
    semgrep = collections.defaultdict(dict)
    for f in load_json(semgrep_file):
        name = f.get("repository", {}).get("name", "").split("/")[-1]
        if (f.get("found_dependency", {}).get("ecosystem") != "pypi" or f.get("status") != "open"
                or not provenance(check_provenance, name, f.get("location", {}).get("file_path"))):
            continue
        url = f.get("line_of_code_url") or ""
        commit = url.split("/blob/")[1].split("/")[0] if "/blob/" in url else None
        semgrep[canonical_repo_name(name)][(f.get("rule", {}).get("name"), commit)] = f
    semgrep = {k: list(v.values()) for k, v in semgrep.items()}
    secrets = collections.Counter(
        canonical_repo_name(a["repo_name"].split("/")[-1]) for a in load_json(secrets_file)
        if a.get("state") == "open")

    findings = {}
    for name, full in upstreams().items():
        codeql = [a for a in load_json(snapshot / f"{name}_code_analysis.json")
                  if a.get("state") == "open"
                  and a.get("most_recent_instance", {}).get("category") == "/language:python"
                  and a.get("most_recent_instance", {}).get("analysis_key") == OWN_CODEQL_WORKFLOW
                  and provenance(check_provenance, name,
                                 a.get("most_recent_instance", {}).get("location", {}).get("path"))]
        dependabot = [a for a in load_json(snapshot / f"{name}_dependabot_alerts.json")
                      if a.get("state") == "open"
                      and a.get("dependency", {}).get("package", {}).get("ecosystem") == "pip"
                      and provenance(check_provenance, name, a.get("dependency", {}).get("manifest_path"))]
        key = canonical_repo_name(name)
        ssc = semgrep.get(key, [])
        if codeql or dependabot or ssc or secrets.get(key):
            findings[full] = {"codeql": codeql, "dependabot": dependabot, "ssc": ssc,
                              "secrets": secrets.get(key, 0)}
    return findings


def as_list(v):
    if isinstance(v, list):
        return v
    return ast.literal_eval(v) if v else []


def load_mitre():
    capecs = load_json(latest_dir("capec.json") / "capec.json")
    attack = {a["technique_id"]: a for a in load_json(latest_dir("attack.json") / "attack.json")}
    by_cwe = collections.defaultdict(list)
    for c in capecs:
        for w in as_list(c.get("related_weaknesses")):
            by_cwe[w].append(c)
    return by_cwe, attack


def norm_cwe(raw):
    m = re.search(r"cwe-0*(\d+)", str(raw), re.I)
    return f"CWE-{m.group(1)}" if m else None


def cwe_link(cwe):
    return f"https://cwe.mitre.org/data/definitions/{cwe.split('-')[1]}.html"


def vuln_link(vid):
    return (f"https://nvd.nist.gov/vuln/detail/{vid}" if vid.upper().startswith("CVE")
            else f"https://github.com/advisories/{vid}")


def attack_link(tid):
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


MAX_ROWS = 40  # keeps the body under GitHub's 65,536-character issue limit


NO_CVE_NOTE = ("No known vulnerabilities (CVE/GHSA) were found in the declared dependencies. The findings below are "
               "source-code weaknesses (CWE) found by CodeQL; they have no CVE because a CVE identifies a vulnerability "
               "already disclosed in a released product, whereas these are candidate weaknesses in this project's own "
               "code, linked to the standards through their CWE.")


def details(title, rows, empty=None):
    if not rows:
        if empty:
            return f"<details><summary><b>{title}</b>: none</summary>\n\n{empty}\n\n</details>"
        return f"<details><summary><b>{title}</b>: none</summary></details>"
    shown = rows[:MAX_ROWS]
    if len(rows) > MAX_ROWS:
        shown.append(f"- ... and {len(rows) - MAX_ROWS} more (full list available on request)")
    body = "\n".join(shown)
    return f"<details><summary><b>{title}</b> ({len(rows)})</summary>\n\n{body}\n\n</details>"


def standards_sections(f, mitre):
    by_cwe, attack = mitre
    vulns, cwes, owasp = {}, {}, set()
    for a in f["dependabot"]:
        adv = a.get("security_advisory", {})
        vid = adv.get("cve_id") or adv.get("ghsa_id")
        pkg = a.get("dependency", {}).get("package", {}).get("name")
        vulns.setdefault(vid, {"pkgs": set(), "sev": adv.get("severity"), "cvss": (adv.get("cvss") or {}).get("score"),
                               "epss": (adv.get("epss") or {}).get("percentage"), "src": set()})
        vulns[vid]["pkgs"].add(pkg); vulns[vid]["src"].add("Dependabot")
        for w in adv.get("cwes") or []:
            cwes.setdefault(w["cwe_id"], {"name": w.get("name"), "src": set()})["src"].add("Dependabot")
    for x in f["ssc"]:
        vid = x.get("vulnerability_identifier")
        if not vid:
            continue
        v = vulns.setdefault(vid, {"pkgs": set(), "sev": x.get("severity"), "cvss": None,
                                   "epss": (x.get("epss_score") or {}).get("score")
                                   if isinstance(x.get("epss_score"), dict) else x.get("epss_score"), "src": set()})
        v["pkgs"].add((x.get("found_dependency") or {}).get("package")); v["src"].add("Semgrep SSC")
        rule = x.get("rule", {})
        for name in rule.get("cwe_names") or []:
            cwe = norm_cwe(name)
            if cwe:
                cwes.setdefault(cwe, {"name": name.split(": ", 1)[-1], "src": set()})["src"].add("Semgrep SSC")
        owasp.update(rule.get("owasp_names") or [])
    for a in f["codeql"]:
        for tag in a.get("rule", {}).get("tags") or []:
            cwe = norm_cwe(tag) if "cwe" in tag else None
            if cwe:
                cwes.setdefault(cwe, {"name": None, "src": set()})["src"].add("CodeQL")

    def key_num(s):
        return int(re.sub(r"\D", "", s) or 0)

    vrows = []
    rank = {s: i for i, s in enumerate(SEVERITIES)}
    for vid in sorted(vulns, key=lambda k: (rank.get(str(vulns[k]["sev"]).lower(), 9), str(k))):
        v = vulns[vid]
        extra = []
        if v["cvss"]:
            extra.append(f"CVSS {v['cvss']}")
        if v["epss"]:
            extra.append(f"EPSS {float(v['epss']):.4f}")
        vrows.append(f"- [{vid}]({vuln_link(vid)}): {v['sev'] or 'n/a'}"
                     f"{' (' + ', '.join(extra) + ')' if extra else ''}; package(s): "
                     f"{', '.join(sorted(p for p in v['pkgs'] if p))}; source: {', '.join(sorted(v['src']))}")
    crows = [f"- [{c}]({cwe_link(c)}){': ' + cwes[c]['name'] if cwes[c]['name'] else ''}; "
             f"source: {', '.join(sorted(cwes[c]['src']))}" for c in sorted(cwes, key=key_num)]
    capecs = {}
    for c in cwes:
        for cp in by_cwe.get(c, []):
            capecs.setdefault(cp["capec_id"], {"cp": cp, "cwes": set()})["cwes"].add(c)
    prows, techniques = [], {}
    for cid in sorted(capecs, key=key_num):
        cp, via = capecs[cid]["cp"], capecs[cid]["cwes"]
        prows.append(f"- [{cid}](https://capec.mitre.org/data/definitions/{key_num(cid)}.html): {cp['name']} "
                     f"(likelihood: {cp.get('likelihood_of_attack') or 'n/a'}, severity: {cp.get('typical_severity') or 'n/a'}); "
                     f"via {', '.join(sorted(via, key=key_num))}")
        for tid in as_list(cp.get("related_attack_techniques")):
            techniques.setdefault(tid, set()).add(cid)
    trows = [f"- [{tid}]({attack_link(tid)}): {attack.get(tid, {}).get('name', 'n/a')}; via {', '.join(sorted(v, key=key_num))}"
             for tid, v in sorted(techniques.items())]
    orows = [f"- {o}" for o in sorted(owasp)]
    return "\n\n".join([
        details("CVE / GHSA: vulnerabilities in declared dependencies", vrows, empty=NO_CVE_NOTE),
        details("CWE: weakness types", crows),
        details("CAPEC: attack patterns related to the CWEs above", prows),
        details("MITRE ATT&CK: techniques related to the CAPECs above", trows),
        details("OWASP Top 10: risk categories (Semgrep rule metadata)", orows),
    ])


def evidence(f, snapshot_date):
    commits = {a.get("most_recent_instance", {}).get("commit_sha") for a in f["codeql"]}
    for x in f["ssc"]:
        url = x.get("line_of_code_url") or ""
        if "/blob/" in url:
            commits.add(url.split("/blob/")[1].split("/")[0])
    commits.discard(None)
    lines = [f"- Snapshot of the analysis data: {snapshot_date}"]
    if commits:
        # These are commits of the study's fork: the upstream default branch plus the
        # fork's own CI configuration commits on top of it, not upstream commits.
        lines.append("- Analyzed commit(s) of the study's fork (upstream default branch at that date, plus only "
                     "CI configuration commits): " + ", ".join(f"`{c[:12]}`" for c in sorted(commits)))
    lines.append("- Each identifier below links to its public reference (NVD/GitHub Advisory Database, MITRE CWE, "
                 "MITRE CAPEC, MITRE ATT&CK, OWASP).")
    lines.append("- CAPEC and ATT&CK entries are derived from the CWEs found, through MITRE's own mappings "
                 "(CAPEC `Related_Weaknesses` and `Taxonomy_Mappings`); they describe how such weaknesses are "
                 "typically exploited, not attacks observed against this project.")
    return "\n".join(lines)


def sev_counts(alerts, getter):
    c = collections.Counter((getter(a) or "unknown").lower() for a in alerts)
    return " / ".join(f"{c[s]} {s}" for s in SEVERITIES if c[s]) or "-"


def reachable_count(f):
    return sum(1 for x in f["ssc"] if x.get("reachability") in ("reachable", "always reachable"))


def reading_guide(f):
    # Only Semgrep Supply Chain assesses reachability; the guide tells maintainers
    # up front whether the report contains anything worth their time.
    reach = reachable_count(f)
    if reach:
        lead = (f"**{reach} dependency finding(s) were found reachable from this project's code** (Semgrep Supply "
                "Chain column above); these are the only ones we suggest looking at.")
    else:
        lead = ("**No finding was found reachable from this project's code** (Semgrep Supply Chain column above), "
                "so **you can disregard this report entirely**.")
    note = ("" if not f["secrets"] else
            f" The one exception is {f['secrets']} secret scanning alert(s) for possibly exposed credentials, "
            "which are worth a quick check in the repository's secret scanning tab.")
    return (lead + note + " CodeQL and Dependabot do not assess reachability, so their findings are listed only "
            "as unverified candidates; many of them are likely to be in tests, examples, scripts, or intended "
            "behavior, and we do not ask you to triage them.")


def summary_table(f):
    reach = reachable_count(f)
    rows = [
        "| Tool | What it analyzes | Open findings | By severity |",
        "|---|---|---:|---|",
        f"| CodeQL | Python source code | {len(f['codeql'])} | "
        f"{sev_counts(f['codeql'], lambda a: a.get('rule', {}).get('security_severity_level'))} |",
        f"| Dependabot | declared Python dependencies | {len(f['dependabot'])} | "
        f"{sev_counts(f['dependabot'], lambda a: a.get('security_advisory', {}).get('severity'))} |",
        f"| Semgrep Supply Chain | Python dependencies, with reachability | {len(f['ssc'])} "
        f"({reach} reachable) | {sev_counts(f['ssc'], lambda a: a.get('severity'))} |",
    ]
    return "\n".join(rows)


MAX_PRIVATE_ROWS = 150


def private_details(f):
    lines = ["", "#### Detailed findings (private)", ""]
    for a in f["codeql"]:
        loc = a.get("most_recent_instance", {}).get("location", {})
        lines.append(f"- CodeQL `{a['rule'].get('id')}` at `{loc.get('path')}:{loc.get('start_line')}`")
    for a in f["dependabot"]:
        adv = a.get("security_advisory", {})
        pkg = a.get("dependency", {}).get("package", {}).get("name")
        lines.append(f"- Dependabot `{pkg}`: {adv.get('cve_id') or adv.get('ghsa_id')} ({adv.get('severity')})")
    for x in f["ssc"]:
        dep = (x.get("found_dependency") or {}).get("package")
        lines.append(f"- Semgrep SSC `{dep}`: {x.get('vulnerability_identifier')} ({x.get('reachability')})")
    items = lines[3:]
    if len(items) > MAX_PRIVATE_ROWS:
        lines = lines[:3] + items[:MAX_PRIVATE_ROWS] + [
            f"- ... and {len(items) - MAX_PRIVATE_ROWS} more (full list available on request)"]
    if f["secrets"]:
        lines.append(f"- GitHub secret scanning: {f['secrets']} open alert(s) for possibly exposed credentials "
                     f"(values and locations withheld; please check the repository's secret scanning tab).")
    return "\n".join(lines)


def render(full, f, snapshot_date, private, mitre):
    text = TEMPLATE.read_text()
    text = re.sub(r"<!--.*?-->\n*", "", text, flags=re.S)
    title_line, body = text.split("\n---\n", 1)
    title = title_line.replace("**Title:**", "").strip().replace("{{REPO}}", full)
    lines = []
    for line in body.splitlines():
        if line.startswith("[PRIVATE ONLY]"):
            if private:
                lines.append(line.replace("[PRIVATE ONLY] ", ""))
                lines.append(private_details(f))
            continue
        if line.startswith("[PRIVATE NOTE]"):
            if private:
                lines.append(line.replace("[PRIVATE NOTE]", "", 1).lstrip(" "))
            continue
        if line.startswith("[PUBLIC ONLY]"):
            if not private:
                lines.append(line.replace("[PUBLIC ONLY]", "", 1).lstrip(" "))
            continue
        lines.append(line)
    body = "\n".join(lines).strip() + "\n"
    if len(body) > 65000:
        sys.exit(f"{full}: rendered body has {len(body)} characters, above GitHub's limit; lower MAX_ROWS")
    for k, v in {"{{REPO}}": full, "{{SNAPSHOT_DATE}}": snapshot_date,
                 "{{SUMMARY_TABLE}}": summary_table(f),
                 "{{READING_GUIDE}}": reading_guide(f),
                 "{{EVIDENCE}}": evidence(f, snapshot_date),
                 "{{STANDARDS_SECTIONS}}": standards_sections(f, mitre)}.items():
        body = body.replace(k, v)
    return title, body


def gh(session, method, path, **kw):
    # Read-only calls retry on transient network errors; writes never do (a
    # dropped connection after GitHub created the issue would duplicate it).
    attempts = 5 if method == "GET" else 1
    for i in range(attempts):
        try:
            r = session.request(method, f"{API}{path}", timeout=60, **kw)
            break
        except requests.exceptions.ConnectionError:
            if i == attempts - 1:
                raise
            time.sleep(10 * 2 ** i)
    if r.status_code in (403, 429) and "rate limit" in r.text:
        # Retrying while blocked tends to extend the block, so stop the whole run.
        wait = r.headers.get("retry-after") or r.headers.get("x-ratelimit-reset") or "not given"
        sys.exit(f"GitHub rate limit on {method} {path} ({r.status_code}); retry-after/reset: {wait}. "
                 "Stop sending and try again later (24 h is a safe default for content-creation limits).")
    if r.status_code >= 400 and not (method == "GET" and r.status_code == 404):
        raise RuntimeError(f"{method} {path} -> {r.status_code}: {r.text[:300]}")
    return r


# Channels named by repositories' security policies, read manually (SECURITY.md in
# the repository, its organization's .github repository, or the page it links to).
# Only consulted when PVR is disabled. "public-issue": the policy asks for GitHub
# issues or gives no reporting instructions; "email" / "external": the policy asks
# for that channel (and usually forbids public issues). Any other repository with a
# security policy is held as "policy-review" until it is read and added here.
# Projects whose maintainers asked not to be contacted again. Never notified,
# by any channel, whatever their findings; submit() refuses them as well.
# Kept outside version control ({"owner/repo": "reason"}), so that no project is identified.
OPT_OUT_FILE = ISSUES / "private" / "opt_out.json"
OPT_OUT = json.loads(OPT_OUT_FILE.read_text(encoding="utf-8")) if OPT_OUT_FILE.exists() else {}

POLICY_CHANNELS = {
    "couler-proj/couler": ("public-issue", None),          # "report ... by filing issues on GitHub"
    "enlite-ai/maze": ("public-issue", None),              # "use the GitHub Issue Tracker"
    "piskvorky/gensim": ("public-issue", None),            # "Open a ticket and add the security label"
    "OML-Team/open-metric-learning": ("public-issue", None),  # supported versions only, no instructions
    "activeloopai/deeplake": ("email", "security@activeloop.ai"),
    "apache/superset": ("email", "security@superset.apache.org"),
    "autogluon/autogluon": ("email", "aws-security@amazon.com"),  # or HackerOne (AWS VDP)
    "determined-ai/determined": ("email", "security@determined.ai"),
    "dmlc/xgboost": ("email", "security@xgboost-ci.net"),  # https://xgboost.readthedocs.io/en/latest/security.html
    "Lightning-AI/pytorch-lightning": ("email", "developer@lightning.ai"),  # SECURITY.md holds only this address
    "recommenders-team/recommenders": ("email", "recommenders-security@lists.lfaidata.foundation"),
    "langflow-ai/langflow": ("external", "https://hackerone.com/ibm"),
    # bokeh/bokeh: policy names Tidelift, but a maintainer asked for public issues instead (issue #15554).
    "bokeh/bokeh": ("public-issue", None),
    "numpy/numpy": ("email", "security@tidelift.com"),  # Tidelift security contact, by e-mail
    "scikit-image/scikit-image": ("email", "security@tidelift.com"),  # Tidelift security contact, by e-mail
    # Policy asks for GitHub Security Advisories, but PVR is disabled: no usable channel.
    "rodrigo-arenas/Sklearn-genetic-opt": ("policy-review", None),
}


def has_security_policy(session, full):
    owner, name = full.split("/")
    r = session.post(f"{API}/graphql", timeout=60, json={
        "query": "query($o:String!,$n:String!){repository(owner:$o,name:$n){isSecurityPolicyEnabled}}",
        "variables": {"o": owner, "n": name}})
    r.raise_for_status()
    return bool(((r.json().get("data") or {}).get("repository") or {}).get("isSecurityPolicyEnabled"))


def channel_for(session, full):
    """Returns (channel, contact): private (PVR) > channel named by the security
    policy (public-issue, email or external) > public-issue when there is no policy."""
    repo = gh(session, "GET", f"/repos/{full}")
    if repo.status_code == 404:
        return "missing", None
    if repo.json().get("archived"):
        return "archived", None
    pvr = gh(session, "GET", f"/repos/{full}/private-vulnerability-reporting")
    if pvr.status_code == 200 and pvr.json().get("enabled"):
        return "private", None
    if not repo.json().get("has_issues", True):
        return "no-channel", None
    if full in POLICY_CHANNELS:
        return POLICY_CHANNELS[full]
    if has_security_policy(session, full):
        return "policy-review", None
    return "public-issue", None


def as_plain_text(body):
    body = re.sub(r"<details><summary><b>(.*?)</b>(.*?)</summary>", r"\1\2", body)
    return re.sub(r"</?details>|</?summary>|</?b>", "", body)


def prior_public_issue(full):
    m = read_meta(full)
    return m.get("url", "") if m.get("channel") == "public-issue" and "/issues/" in m.get("url", "") else ""


def apology(full, issue_url):
    return (f"On October 21, 2026, before reading your security policy, we opened a public GitHub\n"
            f"issue with an aggregated version of these results ({issue_url}).\n"
            f"Your policy asks for security reports to be sent through this channel instead, and we\n"
            f"apologize for that. The public issue contained only aggregated counts and identifiers\n"
            f"that are already public (no file paths, line numbers or credentials); we have fixed\n"
            f"our script so that it reads the security policy before choosing a channel.\n\n")


EMAIL_INTRO = ("The analysis is part of an academic study on software security in the open-source Artificial "
               "Intelligence (AI) supply chain. The findings were produced by automated tools, but they are not raw "
               "tool output: they were filtered and mapped onto a knowledge graph of open security standards (CWE, "
               "CVE/GHSA, CPE, CVSS, EPSS, CAPEC, MITRE ATT&CK, OWASP Top 10) to help prioritize them. They are still "
               "candidates for verification, not confirmed vulnerabilities.")


def email_text(full, private_body, intro=""):
    """Markdown message -> plain-text e-mail: no tables, headings, bold or link syntax; wrapped at 72 columns."""
    import textwrap
    text = as_plain_text(private_body)
    text = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r"\1 (\2)", text)
    text = re.sub(r"[`*]", "", text)
    out, header = [], None
    for line in text.splitlines():
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells):
                continue
            if header is None:
                header = cells
                continue
            first, rest = cells[0], [f"{h.lower()}: {c}" for h, c in zip(header[1:], cells[1:]) if c and c != "-"]
            out.append(f"- {first}: " + "; ".join(rest))
            continue
        header = None
        m = re.match(r"^#{2,4} (.+)$", line)
        if m:
            out += [m.group(1).upper()]
            continue
        out.append(line)
    text = "\n".join(out)
    text = re.sub(r"\n{3,}", "\n\n", text)
    lead = ("We are reaching out as part of an academic study on software security in the open-source Artificial "
            "Intelligence (AI) supply chain. As part of this study, we ran automated static analysis on "
            f"{full} and would like to share the aggregated results with you, so that the project can verify "
            "them and act if needed.")
    text = text.replace(lead, EMAIL_INTRO + f"\n\nBelow are the results for {full}, so that the project can "
                        "verify them and act if needed.")
    text = re.sub(r" The results are not raw tool output: .*?help prioritize them\.", "", text)
    text = text.replace("Hello maintainers,\n\n", "Hello maintainers,\n\n" + intro, 1)
    wrapped = []
    for para in text.split("\n"):
        if len(para) <= 72:
            wrapped.append(para)
            continue
        indent = "  " if para.startswith("- ") else ""
        wrapped.append(textwrap.fill(para, 72, subsequent_indent=indent, break_on_hyphens=False, break_long_words=False))
    return "\n".join(wrapped).strip() + "\n"


def write_contact_draft(full, channel, contact, title, private_body, overwrite=False):
    """Draft for a channel outside GitHub. Never sent by this script."""
    issue_url = prior_public_issue(full)
    intro = apology(full, issue_url) if issue_url else ""
    text = email_text(full, private_body, intro)
    if channel == "email":
        content = f"From: {SENDER}\nTo: {contact}\nSubject: {title}\n\n{text}"
    else:
        content = (f"Channel: {contact}\nTitle: {title}\n"
                   f"(Paste the text below into the report form; this channel is outside GitHub.)\n\n{text}")
    existing = [f for f in private_files(full) if f.name == record_name(full)[:-3] + ".txt"]
    if existing and not overwrite:
        return existing[0], False  # keep hand-edited drafts (e.g. a reply to a maintainer)
    folder = RECORD_DIRS[(f"ready-{channel}", channel)]
    path = existing[0] if existing else PRIVATE_DIR / folder / (record_name(full)[:-3] + ".txt")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path, True


# Records live in blind-review/issues/<group>/<channel>/, so the directory tree mirrors the
# counts in REPORT.md; a record moves when its status changes. blind-review/issues/private/
# repeats the same tree with the private version of each message: <repo>.md for
# private reports, <repo>.txt for e-mail/external texts (sent by hand).
RECORD_DIRS = {
    ("submitted", "public-issue"): "enviados/issue-publica",
    ("submitted", "private"): "enviados/relato-privado",
    ("sent-email", "email"): "enviados/email",
    ("sent-external", "external"): "enviados/formulario-externo",
    ("bounced-email", "email"): "nao-enviados/email-devolvido",
    ("draft", "public-issue"): "pendentes/issue-publica",
    ("draft", "private"): "pendentes/relato-privado",
    ("ready-email", "email"): "pendentes/email",
    ("ready-external", "external"): "pendentes/formulario-externo",
    ("skipped-archived", "archived"): "nao-enviados/arquivado",
    ("skipped-missing", "missing"): "nao-enviados/nao-encontrado",
    ("skipped-no-channel", "no-channel"): "nao-enviados/sem-canal",
    ("skipped-policy-review", "policy-review"): "nao-enviados/politica-sem-canal",
}


def record_name(full):
    return full.replace("/", "__") + ".md"


def folder_of(meta):
    return RECORD_DIRS.get((meta.get("status"), meta.get("channel")), "outros")


def record_path(full):
    """Current record of `full`, wherever it is (or where a new one would go)."""
    name = record_name(full)
    for p in [ISSUES / name, *ISSUES.glob(f"*/*/{name}")]:
        if p.exists() and PRIVATE_DIR not in p.parents:
            return p
    return ISSUES / "pendentes" / name


def private_files(full):
    """Private message(s) of `full`, wherever they are under blind-review/issues/private/."""
    stem = record_name(full)[:-3]
    return [p for p in PRIVATE_DIR.rglob(f"{stem}*") if p.is_file() and LOGS_DIR not in p.parents
            and (p.stem == stem or p.stem.startswith(stem + "_"))]


def place_record(full, meta, text):
    """Writes the record in its status folder and moves its private files along."""
    folder = folder_of(meta)
    target = ISSUES / folder / record_name(full)
    old = record_path(full)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text)
    if old.exists() and old.resolve() != target.resolve():
        old.unlink()
    for f in private_files(full):
        dest = PRIVATE_DIR / folder / f.name
        if f.resolve() != dest.resolve():
            dest.parent.mkdir(parents=True, exist_ok=True)
            f.rename(dest)
    return target


def write_record(full, meta, title, public_body, private_body=None):
    front = "\n".join(f"{k}: {v}" for k, v in meta.items())
    note = ""
    if private_body is not None and meta.get("channel") not in ("email", "external"):
        private_path = PRIVATE_DIR / folder_of(meta) / record_name(full)
        private_path.parent.mkdir(parents=True, exist_ok=True)
        private_path.write_text(f"---\n{front}\nversion: private (as sent through {meta['channel']})\n---\n\n"
                                f"# {title}\n\n{private_body}")
    if private_body is not None:
        note = (f"> Private version of this message: same path under `blind-review/issues/private/` "
                f"(kept out of version control).\n\n")
    place_record(full, meta, f"---\n{front}\n---\n\n{note}# {title}\n\n{public_body}")


def reorganize():
    """Puts every record in the folder of its status and its private files in the
    same folder under blind-review/issues/private/ (one private message per repository)."""
    moved = 0
    for p in sorted(p for p in ISSUES.rglob("*__*.md") if PRIVATE_DIR not in p.parents):
        text = p.read_text()
        head = text.split("---", 2)[1] if text.startswith("---") else ""
        meta = dict(l.split(": ", 1) for l in head.strip().splitlines() if ": " in l)
        full, folder = meta["repo"], folder_of(meta)
        target = ISSUES / folder / p.name
        for f in private_files(full):
            if meta.get("channel") in ("email", "external") and f.suffix == ".md":
                f.unlink()  # the .txt sent by hand is this repository's private message
                continue
            dest = PRIVATE_DIR / folder / f.name
            if f != dest:
                dest.parent.mkdir(parents=True, exist_ok=True)
                f.rename(dest)
                moved += 1
        text = re.sub(r"(?:blind-review/)?issues/private/[\w/.-]*" + re.escape(p.stem) + r"\.txt",
                      f"blind-review/issues/private/{folder}/{p.stem}.txt", text)
        text = re.sub(r"> Private version of this message: `[^`]*`", "> Private version of this message: same path under `blind-review/issues/private/`", text)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        if target != p:
            p.unlink()
            moved += 1
    for d in sorted((d for d in ISSUES.rglob("*") if d.is_dir()), key=lambda d: -len(d.parts)):
        if not any(d.iterdir()):
            d.rmdir()
    print(f"moved: {moved}")


def already_submitted(full):
    p = record_path(full)
    # Skipped repositories (archived, missing, no channel) and drafts for channels
    # outside GitHub (sent manually) are final for this script as well.
    return p.exists() and re.search(r"^status: (submitted|sent-|bounced-|skipped-(?!policy-review)|ready-)", p.read_text(), re.M) is not None


def submit(session, full, channel, title, body):
    if full in OPT_OUT:
        raise RuntimeError(f"{full} opted out of further contact: {OPT_OUT[full]}")
    if channel == "private":
        # Same structure as the web form (Summary / Details / Proof of concept / Impact),
        # which is how GitHub stores reports submitted through the form.
        msg = PRIVATE_DIR / RECORD_DIRS[("draft", "private")] / record_name(full)
        fields = write_pvr_fields(full, msg) if msg.exists() else None
        if fields:
            read = {k: fields[k].read_text().strip() for k in PVR_FIELDS}
            body = (f"### Summary\n\n{read['summary']}\n\n### Details\n\n{read['details']}\n\n"
                    f"### Proof of concept\n\n{read['poc']}\n\n### Impact\n\n{read['impact']}\n")
            title = read["title"]
        r = gh(session, "POST", f"/repos/{full}/security-advisories/reports",
               json={"summary": title, "description": body})
        return r.json().get("html_url")
    # No "labels": GitHub answers 403 when a non-collaborator tries to set them.
    r = gh(session, "POST", f"/repos/{full}/issues", json={"title": title, "body": body})
    return r.json().get("html_url")


def read_meta(full):
    p = record_path(full)
    return read_meta_file(p) if p.exists() else {}


def read_meta_file(p):
    head = p.read_text().split("---", 2)[1]
    return dict(line.split(": ", 1) for line in head.strip().splitlines() if ": " in line)


STATUS_PT = {
    ("submitted", "public-issue"): "Enviado (issue pública)",
    ("submitted", "private"): "Enviado (relatório privado)",
    ("draft", "public-issue"): "Pendente (issue pública)",
    ("draft", "private"): "Pendente (relatório privado)",
    ("skipped-archived", "archived"): "Ignorado (repositório arquivado)",
    ("skipped-missing", "missing"): "Ignorado (repositório não encontrado)",
    ("skipped-no-channel", "no-channel"): "Ignorado (sem issues nem relato privado)",
    ("skipped-policy-review", "policy-review"): "Retido (SECURITY.md sem canal utilizável)",
    ("ready-email", "email"): "Pendente (e-mail pedido pelo SECURITY.md, envio manual)",
    ("ready-external", "external"): "Pendente (formulário externo pedido pelo SECURITY.md, envio manual)",
    ("sent-email", "email"): "Enviado (e-mail)",
    ("bounced-email", "email"): "Devolvido (e-mail do SECURITY.md rejeitou a mensagem)",
    ("sent-external", "external"): "Enviado (formulário externo)",
}


OUT_OF_BAND_PT = "Contato fora do GitHub (canal pedido pelo SECURITY.md)"


INTERACTIONS_BEGIN = "<!-- interacoes:inicio (editado à mão; preservado pelo --report) -->"
INTERACTIONS_END = "<!-- interacoes:fim -->"


def write_report(findings):
    """blind-review/issues/README.md (public-safe: structure, counts, status per repository) and
    blind-review/issues/private/CONSOLIDADO.md (private links, manual sends and the hand-written
    qualification of maintainer interactions, which is preserved between markers)."""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counter, public_counter = collections.Counter(), collections.Counter()
    public_rows, private_rows, manual = [], [], []
    for full in sorted(upstreams().values(), key=str.lower):
        if full not in findings:
            counter["Sem achados"] += 1
            public_counter["Sem achados"] += 1
            public_rows.append(f"| {full} | Sem achados | |")
            private_rows.append(f"| {full} | Sem achados | |")
            continue
        p = record_path(full)
        m = read_meta_file(p) if p.exists() else {}
        label = STATUS_PT.get((m.get("status"), m.get("channel")), f"Sem registro ({m.get('status', '-')})")
        counter[label] += 1
        # Few repositories use each out-of-band channel, and the article describes some of
        # their replies: the public README does not say which one (or with what outcome).
        public_label = OUT_OF_BAND_PT if m.get("channel") in ("email", "external") else label
        public_counter[public_label] += 1
        link = m.get("url", "").strip()
        shown = f"[link]({link})" if link.startswith("http") else (f"`{link}`" if link else "")
        public_rows.append(f"| [{full}](https://github.com/{full}) | {public_label} | "
                           f"{shown if link.startswith('http') and '/security/advisories/' not in link else ''} |")
        if m.get("status") == "draft" and m.get("channel") == "private":
            body = PRIVATE_DIR / folder_of(m) / record_name(full)
            shown = (f"[fazer relato privado](https://github.com/{full}/security/advisories/new) · "
                     f"corpo: `pbcopy < <(sed '1,/^# /d' {body.relative_to(ROOT)})`")
        private_rows.append(f"| [{full}](https://github.com/{full}) | {label} | {shown} |")
        if m.get("channel") in ("email", "external"):
            dest = m.get("email") or POLICY_CHANNELS.get(full, (None, ""))[1]
            manual.append(f"| {full} | {label} | {dest} | `{link}` |")
    summary = "\n".join(f"| {k} | {v} |" for k, v in sorted(counter.items()))
    total = f"| **Total** | **{sum(counter.values())}** |"
    public_summary = "\n".join(f"| {k} | {v} |" for k, v in sorted(public_counter.items()))
    (ISSUES / "README.md").write_text(
        f"# Notificações aos mantenedores\n\nAtualizado em {now} por `fork_attack/security_issues.py --report`.\n\n"
        f"Um registro `.md` por repositório com achados, na pasta da sua situação (`enviados/`, `pendentes/`, "
        f"`nao-enviados/`, cada uma separada por canal; os contatos fora do GitHub ficam só sob `private/`); "
        f"o registro muda de pasta quando a situação muda. "
        f"`TEMPLATE.md` é o modelo da mensagem. A versão privada de cada mensagem fica no mesmo caminho sob "
        f"`private/`, fora do controle de versão.\n\n## Resumo\n\n| Situação | Repositórios |\n|---|---:|\n"
        f"{public_summary}\n{total}\n\n## Por repositório\n\n| Repositório | Situação | Link |\n|---|---|---|\n"
        + "\n".join(public_rows) + "\n\nLinks de relatos privados omitidos.\n")
    consolidated = PRIVATE_DIR / "CONSOLIDADO.md"
    old = consolidated.read_text() if consolidated.exists() else ""
    interactions = (old[old.index(INTERACTIONS_BEGIN):old.index(INTERACTIONS_END) + len(INTERACTIONS_END)]
                    if INTERACTIONS_BEGIN in old and INTERACTIONS_END in old
                    else f"{INTERACTIONS_BEGIN}\n| Repo | Link da interação | Qualificação da resposta | Finalizada | "
                         f"Próxima ação |\n|---|---|---|---|---|\n{INTERACTIONS_END}")
    PRIVATE_DIR.mkdir(parents=True, exist_ok=True)
    consolidated.write_text(
        f"# Notificações e interações: consolidado (privado)\n\nAtualizado em {now} por "
        f"`fork_attack/security_issues.py --report`. Privado: tem links de relatos privados e qualifica respostas "
        f"de pessoas identificáveis.\n\n## Resumo\n\n| Situação | Repositórios |\n|---|---:|\n{summary}\n{total}\n\n"
        f"## Interações com mantenedores\n\n{interactions}\n\n"
        f"## Envios fora do GitHub (pedidos pelo SECURITY.md, envio manual)\n\n"
        f"Copie o `.txt` (`pbcopy < arquivo`). E-mail: cabeçalhos From/To/Subject no topo; formulário externo: "
        f"abra o canal e cole o texto.\n\n| Repo | Situação | Destino | Texto |\n|---|---|---|---|\n"
        + "\n".join(manual) + "\n\n## Por repositório\n\n| Repositório | Situação | Link |\n|---|---|---|\n"
        + "\n".join(private_rows) + "\n")
    write_private_reports_sheet(now)
    for k, v in sorted(counter.items()):
        print(f"{k}: {v}")


PVR_FIELDS = ["title", "summary", "details", "poc", "impact"]
PVR_FIELD_NAMES = {"title": "Title", "summary": "Summary", "details": "Details",
                   "poc": "Proof of concept", "impact": "Impact"}


def write_pvr_fields(full, message_path):
    """Splits a private report into the fields of GitHub's report form (Title, Summary,
    Details, Proof of concept, Impact), one <repo>_campo-<field>.txt file per field."""
    text = message_path.read_text()
    body = text[text.index("Hello maintainers"):]
    # The Summary field is what maintainers read first: the informational notice,
    # the table, and the reading guide (whether the report can be disregarded).
    intro = body[body.index("**This is an informational report"):body.index("### Context of the research")].strip()
    fields = {
        "title": f"[Informational] Static analysis results for {full} (research experiment, "
                 + ("no action requested)" if "can disregard this report entirely" in intro
                    else re.search(r"\*\*(\d+) dependency finding", intro).group(1) + " reachable dependency finding(s))"),
        "summary": intro,
        "details": body.replace(intro, "The table and how to read it are in the Summary above."),
        "poc": ("Not applicable. This is an informational report sharing the results of a research experiment, not "
                "a vulnerability claim. The findings come from automated static analysis (GitHub CodeQL, GitHub "
                "Dependabot and Semgrep Supply Chain) of a fork synchronized with the upstream default branch; no "
                "code was executed against any deployment of the project and no exploitation was attempted."),
        "impact": ("None claimed. Only findings that Semgrep Supply Chain marks as reachable (see the table in the "
                   "Summary) may deserve a look; if there are none, the report can be disregarded entirely. The "
                   "CWE, CAPEC and ATT&CK entries in the Details field are derived mechanically from MITRE's "
                   "mappings and describe how such weaknesses are typically exploited in general, not anything "
                   "observed in or applicable to this project."),
    }
    stem = message_path.with_suffix("")
    paths = {}
    for k in PVR_FIELDS:
        paths[k] = stem.parent / f"{stem.name}_campo-{k}.txt"
        paths[k].write_text(fields[k].strip() + "\n")
    return paths


def write_private_reports_sheet(now):
    """blind-review/issues/private/RELATOS_PRIVADOS.md: every GitHub private vulnerability report, sent and pending."""
    sent, pending, blocks = [], [], []
    for p in sorted(ISSUES.glob("*/relato-privado/*__*.md"), key=lambda p: p.name.lower()):
        if PRIVATE_DIR in p.parents:
            continue
        m = read_meta_file(p)
        full = m["repo"]
        if m.get("status") == "submitted":
            ghsa = m.get("url", "").rstrip("/").split("/")[-1]
            sent.append(f"| {len(sent) + 1} | [{full}](https://github.com/{full}) | [{ghsa}]({m.get('url', '')}) | "
                        f"{m.get('updated_at', '')[:10]} |")
            continue
        message = PRIVATE_DIR / folder_of(m) / record_name(full)
        fields = write_pvr_fields(full, message)
        n = len(pending) + 1
        pending.append(f"| {n} | [{full}](#{n}-{full.replace('/', '').replace('.', '').lower()}) | "
                       f"[abrir formulário](https://github.com/{full}/security/advisories/new) | |")
        lines = [f"### {n}. {full}", "",
                 f"Formulário: https://github.com/{full}/security/advisories/new", ""]
        lines += [f"- **{PVR_FIELD_NAMES[k]}**: `pbcopy < {fields[k].relative_to(ROOT)}`" for k in PVR_FIELDS]
        lines += ["- Demais campos (produtos afetados, severidade, CWE): em branco; marque *I used AI assistance*.",
                  "- GHSA criado: ", ""]
        blocks.append("\n".join(lines))
    (PRIVATE_DIR / "RELATOS_PRIVADOS.md").write_text(
        f"# Relatos privados (GitHub Private Vulnerability Reporting)\n\nAtualizado em {now} por "
        f"`fork_attack/security_issues.py --report`. {len(sent)} enviados, {len(pending)} pendentes.\n\n"
        f"## Pendentes ({len(pending)})\n\n"
        "O formulário tem os campos Title, Summary, Details, Proof of concept e Impact. Para cada repo, rode o "
        "comando do campo (a partir de `~/IdeaProjects/fork-attack`) e cole no campo correspondente. O GitHub "
        "bloqueia após cerca de 10 relatos privados seguidos: faça no máximo um lote de 10 por dia.\n\n"
        "Alternativa pelo script (envia título e descrição pela API):\n\n"
        "```\ncd ~/IdeaProjects/fork-attack && export FORKS_DIR=~/IdeaProjects/forks GITHUB_TOKEN=$(gh auth token) && "
        "echo yes | .venv/bin/python -m fork_attack.security_issues --submit --channel private --batch-size 10 "
        "--sleep 180 2>&1 | tee -a blind-review/issues/private/logs/send_log.txt; .venv/bin/python -m fork_attack.security_issues "
        "--report\n```\n\n"
        "| # | Repo | Formulário | GHSA |\n|---|---|---|---|\n" + "\n".join(pending) + "\n\n"
        + "\n".join(blocks) + f"\n## Enviados ({len(sent)})\n\n"
        "Todos em triagem até a última verificação. Aceite o convite de crédito quando aparecer na página do relato.\n\n"
        "| # | Repo | Relato | Enviado em |\n|---|---|---|---|\n" + "\n".join(sent) + "\n")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", action="append", default=[], help="upstream owner/name (repeatable); default: all")
    ap.add_argument("--offline", action="store_true", help="dry run without GitHub API calls (channel unknown)")
    ap.add_argument("--submit", action="store_true", help="actually send the reports")
    ap.add_argument("--sleep", type=float, default=30.0, help="seconds between submissions")
    ap.add_argument("--batch-size", type=int, default=10,
                    help="with --submit: send only the next N not-yet-submitted repositories (default 10)")
    ap.add_argument("--report", action="store_true",
                    help="write blind-review/issues/README.md (public-safe) and blind-review/issues/private/CONSOLIDADO.md for the whole corpus")
    ap.add_argument("--channel", choices=["private", "public-issue"],
                    help="with --submit: only repositories whose last recorded channel is this one "
                         "(e.g. keep sending public issues while private reports are rate-limited)")
    ap.add_argument("--reorganize", action="store_true",
                    help="move records into blind-review/issues/<group>/<channel>/ according to their status")
    ap.add_argument("--contact-drafts", action="store_true",
                    help="write e-mail/external drafts for every repository in POLICY_CHANNELS that asks for "
                         "them, including those that already received a public issue (never sends anything)")
    ap.add_argument("--skip-provenance", action="store_true",
                    help="dry run only: skip the FORKS_DIR provenance filter (counts will differ from the thesis)")
    args = ap.parse_args()
    if not os.environ.get("FORKS_DIR") and not args.skip_provenance:
        sys.exit("FORKS_DIR is not set: the provenance filter needs the local fork clones "
                 "(use --skip-provenance for a rough dry run)")
    if args.submit and args.skip_provenance:
        sys.exit("--submit requires the provenance filter (unset --skip-provenance)")

    snapshot = latest_dir("*_dependabot_alerts.json")
    semgrep_file = latest_dir("semgrep_findings.json") / "semgrep_findings.json"
    secrets_file = latest_dir("secret_scanning_alerts.json") / "secret_scanning_alerts.json"
    findings = collect(snapshot, semgrep_file, secrets_file, not args.skip_provenance)
    mitre = load_mitre()
    if args.reorganize:
        reorganize()
        return
    if args.report:
        write_report(findings)
        return
    if args.contact_drafts:
        for full, (channel, contact) in sorted(POLICY_CHANNELS.items()):
            if channel not in ("email", "external") or full not in findings:
                continue
            title, _ = render(full, findings[full], snapshot.name, False, mitre)
            _, private_body = render(full, findings[full], snapshot.name, True, mitre)
            path, new = write_contact_draft(full, channel, contact, title, private_body)
            print(f"{'written' if new else 'kept (already exists)'}: {path.relative_to(ROOT)}")
        return
    targets = sorted(r for r in findings if (not args.repo or r in args.repo) and r not in OPT_OUT)
    if args.submit:
        pending = [r for r in targets if not already_submitted(r)
                   and (not args.channel or read_meta(r).get("channel") == args.channel)]
        targets = pending[:args.batch_size]
        print(f"batch: {len(targets)} of {len(pending)} pending -> {', '.join(targets)}")
    unknown = set(args.repo) - set(findings)
    if unknown:
        print(f"without findings or not in settings.repositories: {sorted(unknown)}")

    if args.submit:
        if args.offline or "GITHUB_TOKEN" not in os.environ:
            sys.exit("--submit needs GITHUB_TOKEN set and cannot be combined with --offline")
        answer = input(f"Send this batch of {len(targets)} report(s) to upstream maintainers? Type 'yes' to continue: ")
        if answer.strip() != "yes":
            sys.exit("aborted")

    session = requests.Session()
    session.headers.update({"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})
    if os.environ.get("GITHUB_TOKEN"):
        session.headers["Authorization"] = f"Bearer {os.environ['GITHUB_TOKEN']}"

    ISSUES.mkdir(exist_ok=True)
    summary = collections.Counter()
    for full in targets:
        if already_submitted(full):
            summary["already-submitted"] += 1
            continue
        channel, contact = ("unknown (offline)", None) if args.offline else channel_for(session, full)
        if channel in ("missing", "archived", "no-channel", "policy-review"):
            place_record(full, {"status": f"skipped-{channel}", "channel": channel},
                         f"---\nrepo: {full}\nchannel: {channel}\nsnapshot: {snapshot.name}\n"
                         f"status: skipped-{channel}\nurl: \n---\n")
            summary[channel] += 1
            continue
        title, public_body = render(full, findings[full], snapshot.name, False, mitre)
        private_body = None
        if channel in ("private", "email", "external") or args.offline:
            _, private_body = render(full, findings[full], snapshot.name, True, mitre)
        body = private_body if channel == "private" else public_body
        meta = {"repo": full, "channel": channel, "email": contact if channel == "email" else "",
                "snapshot": snapshot.name, "status": "draft", "url": "",
                "updated_at": dt.datetime.now(dt.timezone.utc).isoformat()}
        if channel in ("email", "external"):
            path, _ = write_contact_draft(full, channel, contact, title, private_body)
            meta["status"], meta["url"] = f"ready-{channel}", str(path.relative_to(ROOT))
            meta["email"] = contact if channel == "email" else ""
        elif args.submit:
            meta["url"] = submit(session, full, channel, title, body)
            meta["status"] = "submitted"
            time.sleep(args.sleep)
        write_record(full, meta, title, public_body, private_body)
        summary[f"{meta['status']} ({channel})"] += 1
    for k, v in sorted(summary.items()):
        print(f"{k}: {v}")


if __name__ == "__main__":
    main()
