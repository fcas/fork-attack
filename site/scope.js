// View switch ("All filtered findings" vs. "Shipped code and confirmed reachable only"), the triage
// funnel, and the code-location charts. Code location comes from site/data.json (locations), computed
// from each CodeQL finding's path by fork_attack/site.py (code_location).
let SCOPE = "all";
try { if (localStorage.getItem("scope") === "shipped") SCOPE = "shipped"; } catch (e) {}
const shipped = () => SCOPE === "shipped";

const LOCATIONS = ["library", "tests", "examples", "docs", "build"];
const LOCATION_LABEL = {
  library: "Library code (shipped)", tests: "Tests", examples: "Examples and notebooks",
  docs: "Documentation", build: "Build, CI, and tooling",
};
const CONFIRMED = ["reachable", "always reachable"];

// What the switch changes on each tab, shown next to it.
const SCOPE_NOTE = {
  overview: ["Counts include every filtered finding.", "Counts keep CodeQL findings in shipped library code and Semgrep-confirmed reachable dependency findings."],
  corpus: ["Findings column: all CodeQL findings.", "Findings column: CodeQL findings in shipped library code."],
  cwe: ["Hierarchy and queries over all filtered findings.", "Hierarchy hidden (its inherited counts cannot be split by location); queries restricted to shipped library code."],
  reach: ["This tab always shows confirmed-reachable findings only.", "This tab always shows confirmed-reachable findings only."],
  supply: ["Wave 1 of the cascade: any known vulnerability.", "Wave 1 of the cascade: confirmed-reachable vulnerabilities only."],
  report: ["The finding list follows its own checkbox.", "The finding list follows its own checkbox."],
};

function scopeNote(tab) {
  const note = SCOPE_NOTE[tab];
  document.getElementById("scopeNote").textContent = note ? note[shipped() ? 1 : 0] : "This tab is not affected by the switch.";
}

(function scopeSwitch() {
  document.querySelectorAll("[data-scope]").forEach((b) => {
    b.setAttribute("aria-pressed", b.dataset.scope === SCOPE);
    b.addEventListener("click", () => {
      SCOPE = b.dataset.scope;
      try { localStorage.setItem("scope", SCOPE); } catch (e) {}
      document.querySelectorAll("[data-scope]").forEach((x) => x.setAttribute("aria-pressed", x.dataset.scope === SCOPE));
      // Redraw the visible tab and let the others redraw when opened.
      const current = document.querySelector(".panel.active").id;
      ["overview", "corpus", "cwe"].forEach((k) => delete drawn[k]);
      if (drawn.supply) renderCascade();
      showTab(current);
    });
  });
})();

const libraryFindings = () => Object.values(DATA.locations.by_severity.library).reduce((a, b) => a + b, 0);

// ---------- funnel ----------
function funnel() {
  const a = DATA.funnel.alerts, v = DATA.reachability.verdicts, loc = DATA.locations.by_severity.library;
  const analyzed = Object.entries(v).filter(([k]) => k !== "no reachability analysis").reduce((s, [, n]) => s + n, 0);
  const confirmed = CONFIRMED.reduce((s, k) => s + v[k], 0);
  const steps = {
    funnelCode: ["Source code (CodeQL)", [
      ["Raw alerts", a.CodeQL[0]],
      ["Filtered: open, Python, file still present", a.CodeQL[1]],
      ["In shipped library code", libraryFindings()],
      ["…rated critical or high", (loc.critical || 0) + (loc.high || 0)],
    ], "No reachability or exploitability check exists for these: each needs a human to establish an attacker-controlled input."],
    funnelDeps: ["Dependencies (Semgrep Supply Chain)", [
      ["Raw alerts", a["Semgrep Supply Chain"][0]],
      ["Filtered: open, PyPI, manifest still present", a["Semgrep Supply Chain"][1]],
      ["Findings in the knowledge graph", Object.values(v).reduce((s, n) => s + n, 0)],
      ["With a reachability verdict", analyzed],
      ["Confirmed reachable", confirmed],
    ], `${(100 * confirmed / analyzed).toFixed(1)}% of the findings Semgrep could analyze, ${(100 * confirmed / Object.values(v).reduce((s, n) => s + n, 0)).toFixed(1)}% of all.`],
  };
  const max = Math.log10(Math.max(...Object.values(a).map((x) => x[0])));
  for (const [id, [title, rows, foot]] of Object.entries(steps)) {
    document.getElementById(id).innerHTML = `<b class="funneltitle">${title}</b>` + rows.map(([label, n], i) =>
      `<div class="fstep"><span class="flabel">${label}</span><span class="fbar" style="width:${Math.max(4, 100 * Math.log10(n + 1) / max)}%;opacity:${1 - i * 0.13}"></span><b class="fnum">${fmt.format(n)}</b></div>`).join("")
      + `<p class="note">${foot}</p>`;
  }
  const total = Object.values(a).reduce((s, x) => s + x[1], 0);
  document.getElementById("funnelEnd").innerHTML =
    `<div class="kpi"><b>${fmt.format(total)}</b><span>filtered findings, all four sources (CodeQL, Dependabot, Semgrep Supply Chain, Semgrep SAST)</span></div>`
    + `<div class="kpi"><b>${DATA.funnel.maintainer_confirmed}</b><span>finding confirmed as a real vulnerability by its maintainer after the disclosure campaign (a path traversal in a CI script: fixed and published as a low-severity advisory)</span></div>`;
}

function locationChart() {
  const by = DATA.locations.by_severity, c = palette();
  const sev = [["critical", c[1]], ["high", c[4]], ["medium", c[5]]];
  const order = shipped() ? ["library"] : LOCATIONS;
  document.getElementById("locationBox").style.height = `${order.length * 44 + 90}px`;
  chart("locationChart", {
    type: "bar",
    data: {
      labels: order.map((w) => LOCATION_LABEL[w]),
      datasets: sev.map(([s, color]) => ({ label: s, backgroundColor: color, data: order.map((w) => by[w][s] || 0) })),
    },
    options: { indexAxis: "y", maintainAspectRatio: false, scales: { x: { stacked: true, title: { display: true, text: "CodeQL findings" } }, y: { stacked: true } } },
  });
}

// ---------- CodeQL queries by location (CWE tab) ----------
function ruleChart() {
  const order = shipped() ? ["library"] : LOCATIONS;
  const rules = DATA.locations.by_rule
    .map((r) => ({ ...r, n: order.reduce((s, w) => s + (r.where[w] || 0), 0) }))
    .filter((r) => r.n).sort((x, y) => y.n - x.n).slice(0, 20);
  const c = palette(), colors = { library: c[0], tests: c[5], examples: c[3], docs: c[4], build: c[1] };
  document.getElementById("ruleCaption").textContent = shipped()
    ? "CodeQL queries with findings in shipped library code" : "CodeQL queries by code location (20 most frequent)";
  document.getElementById("ruleBox").style.height = `${rules.length * 26 + 70}px`;
  chart("ruleChart", {
    type: "bar",
    data: {
      labels: rules.map((r) => r.id),
      datasets: order.map((w) => ({ label: LOCATION_LABEL[w], backgroundColor: colors[w], data: rules.map((r) => r.where[w] || 0) })),
    },
    options: {
      indexAxis: "y", maintainAspectRatio: false, scales: { x: { stacked: true }, y: { stacked: true, ticks: { autoSkip: false } } },
      plugins: { tooltip: { callbacks: { title: (items) => {
        const r = rules[items[0].dataIndex];
        return `${r.id}: ${r.name}${r.cwes.length ? ` (CWE-${r.cwes.join(", CWE-")})` : ""}`;
      } } } },
    },
  });
}
