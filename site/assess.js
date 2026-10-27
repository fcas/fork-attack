// Assess-a-library tab: for one corpus library, the confirmed-reachable CVEs the knowledge
// graph relates to it (queries/aql_library_assessment.aql, the article's dependency-selection
// query) next to the governance signals of its project, and the verdict that combines them
// (computed by fork_attack/site.py --assess, function verdict()).
let ASSESS;

const VERDICT = {
  lower: ["Lower supply-chain risk", "No confirmed-reachable CVE, and an active project that has not been found without a channel for security reports."],
  monitor: ["Adopt with monitoring", "Either confirmed-reachable CVEs in a project ready to act on reports, or none in a project that is not ready (inactive, archived, or without a channel). Follow the library's advisories and pin patched versions."],
  mitigate: ["Plan your own mitigation", "Confirmed-reachable CVEs in a project that is inactive, archived, or offers no channel for security reports. Expect to track and mitigate these vulnerabilities yourself, for example by pinning patched versions of the affected dependencies."],
};

function assessTab() {
  const load = window.__ASSESS__ ? Promise.resolve(window.__ASSESS__) : fetch("site/assess.json", { cache: "no-cache" }).then((r) => r.json());
  load.then((d) => {
    ASSESS = d;
    ASSESS.byRepo = new Map(d.libraries.map((l) => [l.repo, l]));
    const counts = (v) => d.libraries.filter((l) => l.verdict === v).length;
    kpis("assessKpis", [
      [`${counts("lower")}`, VERDICT.lower[0].toLowerCase()],
      [`${counts("monitor")}`, VERDICT.monitor[0].toLowerCase()],
      [`${counts("mitigate")}`, VERDICT.mitigate[0].toLowerCase()],
      [`${d.libraries.filter((l) => l.cves.length).length}`, "libraries with confirmed-reachable CVEs"],
    ]);
    document.getElementById("assessList").innerHTML = d.libraries
      .map((l) => `<option value="${l.repo}">${l.package || ""}</option>`).join("");
    const input = document.getElementById("assessQuery");
    const pick = () => {
      const q = input.value.trim().toLowerCase();
      const lib = d.libraries.find((l) => l.repo.toLowerCase() === q)
        || d.libraries.find((l) => (l.package || "").toLowerCase() === q || l.repo.split("/")[1].toLowerCase() === q);
      if (lib) renderAssessment(lib);
    };
    input.addEventListener("change", pick);
    document.getElementById("assessGo").addEventListener("click", pick);
    document.querySelectorAll("[data-assess-pick]").forEach((b) => b.addEventListener("click", () => {
      input.value = b.dataset.assessPick; pick();
    }));
    pick();
  });
}

function renderAssessment(l) {
  const yes = (v) => (v === null ? "<span class=\"muted\">not checked (no findings to report)</span>" : v ? "yes" : "no");
  const status = l.status === "stale" ? `inactive (no commit for ${fmt.format(l.days)} days)` : l.status;
  const high = l.cves.filter((c) => c.severity === "high" || c.severity === "critical").length;
  const network = l.cves.filter((c) => c.vector === "Network").length;
  const toAttack = l.cves.filter((c) => c.attack > 0).length;
  const maxEpss = l.cves.reduce((m, c) => Math.max(m, c.epss || 0), 0);
  const v = l.verdicts || {};
  const [title, why] = VERDICT[l.verdict];

  // The facts behind this library's verdict, in the order verdict() weighs them.
  const reasons = [l.cves.length
    ? `${l.cves.length} confirmed-reachable CVE${l.cves.length > 1 ? "s" : ""}`
    : "no confirmed-reachable CVE"];
  if (l.status === "archived") reasons.push("archived repository");
  else if (l.status !== "active") reasons.push("no commit in the last year");
  else reasons.push("active project");
  if (l.pvr === false && l.security_md === false) reasons.push("neither private vulnerability reporting nor a security policy");
  else if (l.pvr || l.security_md) reasons.push(l.pvr ? "accepts private vulnerability reports" : "publishes a security policy");

  let html = `<div class="verdict ${l.verdict}"><span class="muted">Verdict for</span>
    <a href="https://github.com/${l.repo}" target="_blank" rel="noopener">${l.repo}</a>
    <b>${title}</b><p class="why">Because: ${reasons.join("; ")}.</p><p>${why}</p></div>`;

  html += `<div class="grid2">
    <div class="card"><h3 class="cardtitle">Technical exposure (knowledge graph)</h3><div class="kpis">
      <div class="kpi"><b>${l.cves.length}</b><span>distinct confirmed-reachable CVEs</span></div>
      <div class="kpi"><b>${high}</b><span>rated high or critical</span></div>
      <div class="kpi"><b>${network}</b><span>exploitable over the network</span></div>
      <div class="kpi"><b>${toAttack}</b><span>lead to ATT&amp;CK techniques</span></div>
    </div>
    <table class="kv"><tbody>
      <tr><th>Semgrep Supply Chain findings</th><td class="num">${fmt.format(l.findings)}</td></tr>
      <tr><th>Confirmed reachable (with or without a CVE)</th><td class="num">${fmt.format((v.reachable || 0) + (v["always reachable"] || 0))}</td></tr>
      <tr><th>Conditionally reachable</th><td class="num">${fmt.format(v["conditionally reachable"] || 0)}</td></tr>
      <tr><th>Unreachable</th><td class="num">${fmt.format(v.unreachable || 0)}</td></tr>
      <tr><th>No reachability analysis</th><td class="num">${fmt.format(v["no reachability analysis"] || 0)}</td></tr>
      <tr><th>Highest EPSS</th><td class="num">${l.cves.length ? maxEpss.toFixed(3) : "–"}</td></tr>
    </tbody></table></div>
    <div class="card"><h3 class="cardtitle">Governance signals (project)</h3>
    <table class="kv"><tbody>
      <tr><th>Activity</th><td>${status}</td></tr>
      <tr><th>Private vulnerability reporting</th><td>${yes(l.pvr)}</td></tr>
      <tr><th>Security policy (SECURITY.md)</th><td>${yes(l.security_md)}</td></tr>
      <tr><th>Contributors</th><td class="num">${fmt.format(l.contributors)}</td></tr>
      <tr><th>Dependent repositories</th><td class="num">${fmt.format(l.dependents)}</td></tr>
      <tr><th>PyPI downloads per month</th><td class="num">${fmt.format(l.downloads)}</td></tr>
    </tbody></table></div></div>`;

  if (l.cves.length) {
    html += `<h3 class="tabletitle">Confirmed-reachable CVEs</h3><div class="tablewrap"><table><thead><tr>
      <th>CVE</th><th class="num">CVSS</th><th>Severity</th><th class="num">EPSS</th><th>Attack vector</th>
      <th class="num">CAPEC patterns</th><th class="num">ATT&amp;CK techniques</th></tr></thead><tbody>${l.cves.map((c) => `<tr>
      <td><a href="https://nvd.nist.gov/vuln/detail/${c.id}" target="_blank" rel="noopener">${c.id}</a></td>
      <td class="num">${c.cvss ?? "–"}</td><td>${c.severity || "–"}</td>
      <td class="num">${c.epss != null ? c.epss.toFixed(4) : "–"}</td><td>${c.vector || "–"}</td>
      <td class="num">${c.capec}</td><td class="num">${c.attack}</td></tr>`).join("")}</tbody></table></div>`;
  } else if (l.findings) {
    html += `<p class="note">None of this library's Semgrep Supply Chain findings is confirmed reachable. ${fmt.format(v["no reachability analysis"] || 0)} received no reachability analysis, so this is not evidence that they are safe.</p>`;
  }
  document.getElementById("assessResult").innerHTML = html;
}
