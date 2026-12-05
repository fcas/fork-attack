// "Read & report a finding" tab: how to read a finding before acting on it, and a generator of
// single-finding report drafts from site/findings.json (built by fork_attack/site.py --findings).
// The drafts follow what maintainers and bug-bounty platforms asked of reports: one finding, an
// exact location, the attacker model, a reproduction, and the impact. Only the first two can come
// from the tools; the draft marks the rest for the person who verifies the finding.

const GUIDE = [
  ["Which tool said what",
    "<b>CodeQL</b> matches a source-to-sink pattern in the code. This study's configuration counted local inputs (files, environment variables, command-line arguments) as user-provided, which also flags code that only does what its caller asks. "
    + "<b>Dependabot</b> says that a declared dependency version has a published advisory, not that the vulnerable function is used. "
    + "<b>Semgrep Supply Chain</b> adds a reachability verdict: <i>reachable</i> and <i>always reachable</i> mean Semgrep found the vulnerable code in use; <i>unreachable</i>, that it did not; <i>no reachability analysis</i>, that it could not tell."],
  ["Where the code is",
    "Only library code ships to the people who install the package. Findings in tests, examples, notebooks, documentation builds, and CI or release scripts rarely matter to users, and maintainers set them aside first. They can still matter to the project itself, whose build and release pipeline is part of its supply chain."],
  ["Who controls the input",
    "A finding becomes a vulnerability only when someone other than the person running the code controls what reaches it, and gains something they could not already do. A library that opens the path its caller passes crosses no trust boundary. The same function behind a web service, loading a downloaded model or pickle, or evaluating a user-supplied expression may cross one."],
  ["What the severity does not tell",
    "CVSS severity and EPSS scores describe the vulnerability in general. In this corpus, neither one separates the reachable findings from the unreachable ones, so they cannot replace the reachability and trust-boundary questions above."],
  ["What the mappings add",
    "CAPEC attack patterns and ATT&CK techniques are derived from the CWE through MITRE's mappings. They describe how such weaknesses are usually exploited, not an attack observed against the project."],
  ["Before reporting",
    "Read the project's security policy and use the channel it names. Send one finding per report, with the location, the attacker-controlled input, a reproduction, and the impact. If you cannot fill those in, the finding is a candidate for verification, not a report."],
];

const MANIFEST = /(^|\/)(requirements[^/]*\.(txt|in)|[^/]*\.lock|pyproject\.toml|setup\.(py|cfg)|Pipfile[^/]*|poetry\.lock|uv\.lock|environment[^/]*\.ya?ml)$/i;
let REPORT;

function reportTab() {
  document.getElementById("readGuide").innerHTML = GUIDE.map(([t, body]) => `<div class="cat"><b>${t}</b><span>${body}</span></div>`).join("");
  loadFindings().then((f) => {
    REPORT = f;
    const counts = new Map();
    f.codeql.forEach((x) => counts.set(x[0], (counts.get(x[0]) || 0) + 1));
    f.ssc.forEach((x) => counts.set(x[0], (counts.get(x[0]) || 0) + 1));
    document.getElementById("reportRepos").innerHTML = f.repos.map((r, i) => `<option value="${r}">${counts.get(i) || 0} findings</option>`).join("");
    const repo = document.getElementById("reportRepo");
    repo.value = "ray-project/ray";
    ["reportRepo", "reportSource", "reportShipped"].forEach((id) => document.getElementById(id).addEventListener("change", renderReportList));
    renderReportList();
  });
}

function reportRows() {
  const f = REPORT, q = document.getElementById("reportRepo").value.trim().toLowerCase();
  const i = f.repos.findIndex((r) => r.toLowerCase() === q || r.split("/")[1].toLowerCase() === q);
  if (i < 0) return null;
  const only = document.getElementById("reportShipped").checked;
  const sev = { critical: 0, high: 1, medium: 2, low: 3 };
  if (document.getElementById("reportSource").value === "codeql") {
    return f.codeql.filter((x) => x[0] === i && (!only || x[5] === "library"))
      .map((x) => ({ kind: "codeql", repo: f.repos[i], rule: x[1], severity: x[2], path: x[3], line: x[4], where: x[5] }))
      .sort((a, b) => sev[a.severity] - sev[b.severity] || a.path.localeCompare(b.path));
  }
  return f.ssc.filter((x) => x[0] === i && (!only || CONFIRMED.includes(x[2])))
    .map((x) => ({ kind: "ssc", repo: f.repos[i], vuln: x[1], reach: x[2], severity: x[3], path: x[4], line: x[5], package: x[6], fix: x[7], where: x[8] }))
    .sort((a, b) => CONFIRMED.includes(b.reach) - CONFIRMED.includes(a.reach) || (sev[a.severity] ?? 9) - (sev[b.severity] ?? 9));
}

function renderReportList() {
  const rows = reportRows(), table = document.getElementById("reportFindings");
  document.getElementById("reportOut").innerHTML = "";
  if (!rows) { table.innerHTML = "<tbody><tr><td class='muted'>Pick a corpus repository from the list.</td></tr></tbody>"; return; }
  if (!rows.length) { table.innerHTML = "<tbody><tr><td class='muted'>No finding matches. Untick the checkbox to see all of them.</td></tr></tbody>"; return; }
  const ssc = rows[0].kind === "ssc";
  table.innerHTML = `<thead><tr><th>Severity</th><th>${ssc ? "Advisory" : "Query"}</th>${ssc ? "<th>Package</th><th>Reachability</th>" : ""}<th>Location</th><th>Where</th></tr></thead>`
    + `<tbody>${rows.slice(0, 300).map((r, n) => `<tr data-n="${n}" tabindex="0"><td>${r.severity || "—"}</td><td>${ssc ? r.vuln : r.rule}</td>`
      + (ssc ? `<td>${r.package || "—"}</td><td>${r.reach}</td>` : "")
      + `<td><code>${r.path}:${r.line}</code></td><td>${LOCATION_LABEL[r.where]}</td></tr>`).join("")}</tbody>`
    + (rows.length > 300 ? `<caption class="muted">First 300 of ${rows.length}.</caption>` : "");
  table.querySelectorAll("tr[data-n]").forEach((tr) => {
    const open = () => { table.querySelectorAll("tr").forEach((x) => x.classList.remove("picked")); tr.classList.add("picked"); renderReport(rows[+tr.dataset.n]); };
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
  });
}

function reportDraft(r) {
  const f = REPORT, upstream = `https://github.com/${r.repo}/blob/HEAD/${r.path}#L${r.line}`;
  const cweLink = (id) => `CWE-${id} (https://cwe.mitre.org/data/definitions/${id}.html)`;
  const todo = (text) => `> **TO FILL, required:** ${text}`;
  let title, summary, component, remediation;
  if (r.kind === "codeql") {
    const rule = f.rules[r.rule] || { name: r.rule, cwes: [] };
    title = `${rule.name} in \`${r.path}\``;
    summary = `CodeQL's query \`${r.rule}\` ("${rule.name}") flags \`${r.path}\` at line ${r.line}. This is an automated finding; the sections below explain how I verified that an attacker can reach it.`;
    component = [`- Weakness: ${rule.cwes.length ? rule.cwes.map(cweLink).join(", ") : "no CWE tag"}`,
      `- Query help: https://codeql.github.com/codeql-query-help/python/${r.rule.replace("/", "-")}/`];
    remediation = "Follow the query help above. Prefer validating or constraining the input at the trust boundary described in the attacker model, rather than at this line only.";
  } else {
    const adv = f.advisories[r.vuln] || { message: "", cwes: [] };
    const manifest = MANIFEST.test(r.path);
    title = CONFIRMED.includes(r.reach) && !manifest
      ? `${r.package || "Dependency"} ${r.vuln} reached from \`${r.path}\``
      : `${r.package || "Dependency"} ${r.vuln} declared in \`${r.path}\``;
    summary = `${adv.message.split(". ")[0].replace(/\.$/, "")}. Semgrep Supply Chain's reachability verdict for this repository is "${r.reach}"${manifest ? ", at the place where the dependency is declared" : `, at the call in \`${r.path}\` line ${r.line}`}.`;
    component = [`- Vulnerable dependency: ${r.package || "see advisory"} (${r.vuln.startsWith("CVE") ? `https://nvd.nist.gov/vuln/detail/${r.vuln}` : `https://github.com/advisories/${r.vuln}`})`,
      `- Weakness: ${adv.cwes.length ? adv.cwes.join(", ") : "see advisory"}`,
      `- Reachability (Semgrep): ${r.reach}`];
    remediation = r.fix ? `Upgrade to ${r.fix} or later, and raise the lower bound of the declared requirement accordingly.` : "No fixed version was listed with the finding; check the advisory for a patched release or a workaround.";
  }
  return [
    `## ${title}`, "", "### Summary", summary, "",
    "### Affected component",
    `- Repository: https://github.com/${r.repo}`,
    `- Location: \`${r.path}\`, line ${r.line} (${upstream}). Line numbers are those of the commit analyzed on ${f.extraction}; check them against the current default branch.`,
    `- Kind of code: ${LOCATION_LABEL[r.where]}`,
    ...component, "",
    "### Attacker model",
    todo("who controls the input that reaches this code, which trust boundary it crosses (network request, downloaded file or model, data from another user), and what the attacker gains that they could not already do."), "",
    "### Steps to reproduce",
    todo("the exact calls or requests, the configuration (default or not), and the input used."), "",
    "### Proof of concept",
    todo("a minimal script or request and its output, run against a released version."), "",
    "### Impact",
    todo("who is harmed and how (data read or changed, code executed, service denied). Be specific and avoid worst-case speculation."), "",
    "### Suggested remediation", remediation, "",
    "### Notes",
    "Found with automated static analysis and then verified by hand as described above. Severity is my assessment after verification, not the tool's rating.",
  ].join("\n");
}

function renderReport(r) {
  const warnings = [];
  if (r.where !== "library") warnings.push(`This finding is in ${LOCATION_LABEL[r.where].toLowerCase()}, not in code that ships to users. Maintainers in this study set such findings aside unless they affect the project's own build or release.`);
  if (r.kind === "ssc" && !CONFIRMED.includes(r.reach)) warnings.push(`Semgrep's verdict is "${r.reach}": it did not confirm that the vulnerable code is used. Without that, the finding is a version notice, which bug-bounty platforms reject as ineligible.`);
  if (r.kind === "codeql") warnings.push("CodeQL has no reachability check. Establish who controls the input before anything else: most findings in this corpus turned out to be inputs the caller already controls.");
  const checks = ["The code ships in a released version (not only in tests, examples, docs, or CI).",
    "Someone other than the person running the code controls the input.",
    "I reproduced it against a released version, with default settings.",
    "The impact is concrete and stated without speculation.",
    "I read the project's security policy and will use the channel it names.",
    "The report covers this one finding only."];
  document.getElementById("reportOut").innerHTML = `<div class="grid2">`
    + `<div class="card"><h3 class="cardtitle">Draft report (Markdown)</h3><textarea id="reportText" rows="24" spellcheck="false">${reportDraft(r).replace(/&/g, "&amp;").replace(/</g, "&lt;")}</textarea>`
    + `<div class="controls"><button class="btn" id="reportCopy">Copy</button><span id="reportCopied" class="muted"></span></div></div>`
    + `<div class="card"><h3 class="cardtitle">Before sending</h3>${warnings.map((w) => `<p class="warn">${w}</p>`).join("")}`
    + `<ul class="checklist">${checks.map((c, i) => `<li><label><input type="checkbox" id="chk${i}"> ${c}</label></li>`).join("")}</ul>`
    + `<p class="note">Send only when every box is ticked. If one cannot be, the finding is a candidate for verification, not a report.</p></div></div>`;
  document.getElementById("reportCopy").addEventListener("click", () => {
    const text = document.getElementById("reportText").value;
    (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(
      () => { document.getElementById("reportCopied").textContent = "Copied."; },
      () => { document.getElementById("reportText").select(); document.getElementById("reportCopied").textContent = "Selected: press Ctrl/Cmd+C."; });
  });
  document.getElementById("reportOut").scrollIntoView({ behavior: "smooth", block: "start" });
}

// ---------- Data & ethics tab ----------
const DOWNLOADS = [
  ["Expected counts and analyses (frozen results the package checks)", "data/2026-08-16/expected_counts.json", "data/2026-08-16/expected_analyses.json"],
  ["CodeQL alerts (raw extraction)", "data/2026-08-16/code_analysis_result.csv"],
  ["Semgrep findings (raw extraction)", "data/2026-08-13/semgrep_findings.json"],
  ["CWE hierarchy counts", "data/2026-08-16/all_definitions_agg.csv"],
  ["TOE dataset (disclosure readiness per repository)", "data/2026-10-23/toe_dataset.csv"],
  ["Corpus metrics (stars, downloads, activity)", "data/2026-10-23/repo_popularity.csv"],
  ["Supplementary tables (Markdown)", "supplementary/"],
  ["AQL queries", "queries/"],
  ["Site data: summary, knowledge graph, supply chain, per-library assessment, per-finding records", "site/data.json", "site/ckg.json", "site/supply.json", "site/assess.json", "site/findings.json"],
];

function ethicsTab() {
  const para = (xs) => xs.map((x) => `<p>${x}</p>`).join("");
  document.getElementById("ethicsText").innerHTML = para([
    "The study analyzed public source code. It ran static analysis on forks of the 273 repositories and executed no code against any deployment of a project; no exploitation was attempted.",
    "Results were returned to every project with findings, through the channel its security policy names: private vulnerability reporting, e-mail, or an external platform, and a public issue only where no private channel existed. Public issues carried aggregated counts and identifiers that were already public; file locations were sent only on request or privately.",
    "Maintainers' replies are reported only in aggregate and paraphrased, with no project, person, or quotation identified, here and in the article.",
  ]);
  document.getElementById("optoutText").innerHTML = para([
    "Any project can ask not to be contacted again by replying to the notification it received. Requests are recorded in the notification script's opt-out list and honored in every later contact; two projects are on it so far.",
    "Projects can also keep reports of this kind away with the controls they already have: a security policy that names the accepted channel and format, disabling private reporting or issues, or a platform that screens reports before they reach the maintainers.",
  ]);
  const list = (xs) => `<ul class="checklist">${xs.map((x) => `<li>${x}</li>`).join("")}</ul>`;
  document.getElementById("changesText").innerHTML = "<p class=\"sub\">Changed during the campaign</p>" + list([
    "The channel is chosen from the project's security policy before anything is sent. The first version of the script did not read the policy, and a few public issues went to projects that ask for e-mail or an intermediary; those issues were closed with an apology.",
    "The private-report template was revised to open with a summary table and to say plainly that it shares informational results of a study, which can be disregarded entirely when nothing is reachable.",
    "Itemized details (location, query, and what an attacker would need to control) were sent whenever a maintainer asked for them.",
    "For a program that accepts only verified vulnerabilities, the report was reduced to a single, hand-verified finding.",
    "Opt-out requests are honored, and no further scan results are sent automatically.",
  ]) + "<p class=\"sub\">What we would do differently</p>" + list([
    "Send a short first notice (what was analyzed and the totals) and the details only on request.",
    "Keep findings in tests, examples, documentation, and CI scripts apart from library code from the start.",
    "Verify reachability and the trust boundary of each finding before reporting it as a vulnerability.",
  ]);
  document.getElementById("downloads").innerHTML = `<ul class="checklist">${DOWNLOADS.map(([label, ...paths]) =>
    `<li>${label}: ${paths.map((p) => p.endsWith("/") ? `<code>${p}</code> folder` : `<a href="${p}">${p.split("/").pop()}</a>`).join(", ")}</li>`).join("")}</ul>`
    + "<p class=\"note\">Paths are relative to this repository. The reproducibility package (<code>docker compose</code>) rebuilds the knowledge graph from these files and checks the expected counts.</p>";
  const cite = DATA.meta.citation;
  document.getElementById("citation").innerHTML = cite
    ? `<textarea rows="9" readonly>${cite}</textarea>`
    : "<p class=\"muted\">The citation is withheld while the article is under double-blind review, since it would identify the authors. It will appear here once the review is over.</p>";
}
