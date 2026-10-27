// Interactive explorer for the AI supply chain security study. Reads site/data.json
// (and site/ckg.json for the knowledge-graph tab, in site/ckg.js).
const fmt = new Intl.NumberFormat("en-US");
const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const palette = () => ["--c1", "--c2", "--c3", "--c4", "--c5", "--c6"].map(css);
const charts = {};
let DATA;

function chart(id, config) {
  if (charts[id]) charts[id].destroy();
  Chart.defaults.color = css("--muted");
  Chart.defaults.borderColor = css("--line");
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.locale = "en-US";
  charts[id] = new Chart(document.getElementById(id), config);
}

// Per-finding records (site/findings.json), loaded once when a tab first needs them.
let findingsPromise;
function loadFindings() {
  findingsPromise ||= window.__FINDINGS__ ? Promise.resolve(window.__FINDINGS__) : fetch("site/findings.json", { cache: "no-cache" }).then((r) => r.json());
  return findingsPromise;
}

function kpis(el, items) {
  document.getElementById(el).innerHTML = items
    .map(([value, label]) => `<div class="kpi"><b>${value}</b><span>${label}</span></div>`).join("");
}

// ---------- tabs ----------
const drawn = {};
function showTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.setAttribute("aria-selected", b.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === name));
  scopeNote(name);
  if (!drawn[name]) {
    ({ overview, corpus, cwe, reach, tests, ckg: ckgTab, supply: supplyTab, assess: assessTab, responses: responsesTab,
       readiness: readinessTab, report: reportTab, ethics: ethicsTab })[name]();
    drawn[name] = true;
  }
  history.replaceState(null, "", `#${name}`);
}

// ---------- overview ----------
function overview() {
  const v = DATA.reachability.verdicts;
  const confirmed = v.reachable + v["always reachable"];
  const total = Object.values(v).reduce((a, b) => a + b, 0);
  kpis("kpis", [
    ["273", "AI library repositories analyzed"],
    shipped()
      ? [fmt.format(libraryFindings() + confirmed), `CodeQL findings in shipped library code (${fmt.format(libraryFindings())}) and confirmed-reachable dependency findings (${confirmed})`]
      : ["21,939", "filtered findings (CodeQL, Dependabot, Semgrep)"],
    [`${confirmed}`, `confirmed-reachable dependency findings (${(100 * confirmed / total).toFixed(1)}%)`],
    [fmt.format(DATA.meta.nodes), `knowledge-graph nodes, ${fmt.format(DATA.meta.edges)} edges`],
    ["23.1%", "repositories accepting private vulnerability reports"],
    ["514 days", "median age of reachable CVEs at collection"],
  ]);
  document.getElementById("corpusDate").textContent = DATA.meta.corpus_metrics;
  const order = ["reachable", "always reachable", "conditionally reachable", "unreachable", "no reachability analysis"];
  const c = palette();
  chart("verdictChart", {
    type: "bar",
    data: { labels: order, datasets: [{ data: order.map((k) => v[k]), backgroundColor: [c[2], c[2], c[4], c[0], c[5]] }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } } },
  });
  funnel();
  locationChart();
  chart("channelChart", {
    type: "bar",
    data: { labels: DATA.channels.map((x) => x[0]), datasets: [{ data: DATA.channels.map((x) => x[1]), backgroundColor: c[0] }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } } },
  });
}

// ---------- corpus ----------
const COLS = [
  ["repo", "Repository"], ["origin", "Origin"], ["status", "Status"], ["days", "Days since commit", 1],
  ["stars", "Stars", 1], ["forks", "Forks", 1], ["contributors", "Contributors", 1], ["dependents", "Dependents", 1],
  ["downloads", "Downloads/month", 1], ["findings", "CodeQL findings", 1], ["issues", "Open issues", 1], ["prs", "Open PRs", 1],
];
let sortKey = "stars", sortDir = -1;

function corpus() {
  if (!drawn.corpusListener) {
    ["q", "origin", "status"].forEach((id) => document.getElementById(id).addEventListener("input", renderCorpus));
    drawn.corpusListener = true;
  }
  const buckets = [["≤1 year", 0, 365], ["1–2 years", 366, 730], ["2–3 years", 731, 1095], ["3–5 years", 1096, 1826],
                   ["5–8 years", 1827, 2922], [">8 years", 2923, 1e9]];
  const c = palette();
  chart("inactChart", {
    type: "bar",
    data: {
      labels: buckets.map((b) => b[0]),
      datasets: ["list", "added"].map((o, i) => ({
        label: o === "list" ? "From the curated list" : "Added libraries", backgroundColor: c[i],
        data: buckets.map(([, lo, hi]) => DATA.corpus.filter((r) => r.origin === o && r.days >= lo && r.days <= hi).length),
      })),
    },
    options: { scales: { x: { stacked: true }, y: { stacked: true, title: { display: true, text: "Repositories" } } } },
  });
  chart("scatterChart", {
    type: "scatter",
    data: {
      datasets: ["active", "stale", "archived"].map((s, i) => ({
        label: s === "stale" ? "no commit in a year" : s, backgroundColor: [c[2], c[1], c[5]][i],
        data: DATA.corpus.filter((r) => r.status === s).map((r) => ({ x: r.stars + 1, y: r.downloads + 1, repo: r.repo })),
      })),
    },
    options: {
      scales: { x: { type: "logarithmic", title: { display: true, text: "Stars" } },
                y: { type: "logarithmic", title: { display: true, text: "Downloads/month" } } },
      plugins: { tooltip: { callbacks: { label: (ctx) => `${ctx.raw.repo}: ${fmt.format(ctx.raw.x - 1)} stars, ${fmt.format(ctx.raw.y - 1)} downloads` } } },
    },
  });
  renderCorpus();
}

function renderCorpus() {
  // CodeQL findings per repository: all of them, or only those in shipped library code.
  DATA.corpus.forEach((r) => {
    const w = DATA.locations.by_repo[r.repo] || {};
    r.findings = shipped() ? (w.library || 0) : Object.values(w).reduce((a, b) => a + b, 0);
  });
  COLS.find((c) => c[0] === "findings")[1] = shipped() ? "CodeQL findings (library code)" : "CodeQL findings";
  const q = document.getElementById("q").value.toLowerCase();
  const origin = document.getElementById("origin").value, status = document.getElementById("status").value;
  const rows = DATA.corpus
    .filter((r) => (!q || r.repo.toLowerCase().includes(q) || (r.package || "").toLowerCase().includes(q))
      && (!origin || r.origin === origin) && (!status || r.status === status))
    .sort((a, b) => (a[sortKey] > b[sortKey] ? 1 : a[sortKey] < b[sortKey] ? -1 : 0) * sortDir);
  document.getElementById("count").textContent = `${rows.length} of ${DATA.corpus.length} repositories`;
  const head = COLS.map(([k, label, num]) =>
    `<th data-k="${k}" class="${num ? "num" : ""}" aria-sort="${k === sortKey ? (sortDir > 0 ? "ascending" : "descending") : "none"}">${label}</th>`).join("");
  const body = rows.map((r) => `<tr>${COLS.map(([k, , num]) => {
    if (k === "repo") return `<td><a href="https://github.com/${r.repo}" target="_blank" rel="noopener">${r.repo}</a>${r.package ? `<br><span class="muted">${r.package}</span>` : ""}</td>`;
    if (k === "status") return `<td><span class="chip ${r.status}">${r.status === "stale" ? "inactive" : r.status}</span></td>`;
    return `<td class="${num ? "num" : ""}">${num ? fmt.format(r[k]) : r[k]}</td>`;
  }).join("")}</tr>`).join("");
  const table = document.getElementById("corpusTable");
  table.innerHTML = `<thead><tr>${head}</tr></thead><tbody>${body}</tbody>`;
  table.querySelectorAll("th").forEach((th) => th.addEventListener("click", () => {
    sortDir = th.dataset.k === sortKey ? -sortDir : (COLS.find((c) => c[0] === th.dataset.k)[2] ? -1 : 1);
    sortKey = th.dataset.k;
    renderCorpus();
  }));
}

// ---------- CWE hierarchy ----------
function cwe() {
  // The hierarchy inherits counts from every source and location, so it is hidden in the shipped-code view.
  const hide = shipped();
  ["cweChart", "cweHierNote"].forEach((id) => {
    const el = document.getElementById(id);
    (id === "cweChart" ? el.parentElement : el).hidden = hide;
  });
  document.getElementById("level").closest(".controls").hidden = hide;
  if (!drawn.cweListener) { document.getElementById("level").addEventListener("input", renderCwe); drawn.cweListener = true; }
  if (!hide) renderCwe();
  ruleChart();
}

function renderCwe() {
  const level = document.getElementById("level").value;
  const d = DATA.cwe[level];
  const names = { pillar: "Pillars", category: "Categories", class: "Classes", base: "Bases", variant: "Variants", view: "Views" };
  document.getElementById("levelInfo").textContent =
    `${d.distinct} distinct ${names[level]}, ${fmt.format(d.occurrences)} occurrences`;
  document.getElementById("cweCaption").textContent =
    `${d.top.length === d.distinct ? "All" : `The ${d.top.length} most frequent`} CWE ${names[level]}`;
  const canvas = document.getElementById("cweChart");
  canvas.parentElement.style.height = `${Math.max(240, d.top.length * 24 + 60)}px`;
  chart("cweChart", {
    type: "bar",
    data: { labels: d.top.map((x) => `CWE-${x.id}`), datasets: [{ data: d.top.map((x) => x.count), backgroundColor: palette()[0] }] },
    options: {
      indexAxis: "y", maintainAspectRatio: false,
      plugins: { legend: { display: false }, tooltip: { callbacks: { title: (items) => `CWE-${d.top[items[0].dataIndex].id}: ${d.top[items[0].dataIndex].name}` } } },
    },
  });
}

// ---------- reachability ----------
function reach() {
  const c = palette();
  const age = DATA.reachability.cve_age;
  chart("ageChart", {
    type: "bar",
    data: { labels: Object.keys(age), datasets: [{ data: Object.values(age), backgroundColor: c[1] }] },
    options: { plugins: { legend: { display: false } }, scales: { y: { title: { display: true, text: "Findings" } } } },
  });
  const owasp = DATA.reachability.tables.owasp_reachable;
  chart("owaspChart", {
    type: "bar",
    data: { labels: owasp.rows.map((r) => [r[0], r[1]]), datasets: [{ data: owasp.rows.map((r) => Number(r[2])), backgroundColor: c[3] }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } } },
  });
  if (!drawn.reachListener) { document.getElementById("reachTable").addEventListener("input", renderReachTable); drawn.reachListener = true; }
  renderReachTable();
  loadFindings().then((f) => exposureChart(f.reachable_cve_ages));
}

// Survival-style curve: share of confirmed-reachable findings whose CVE was public for at least x days.
function exposureChart(ages) {
  const n = ages.length, max = ages[n - 1];
  const share = (x) => 100 * ages.filter((a) => a >= x).length / n;
  // One point per distinct age: the curve steps down exactly where a finding's CVE age is passed.
  const points = [{ x: 0, y: 100 }, ...[...new Set(ages)].map((a) => ({ x: a, y: share(a + 1) }))];
  const median = ages[Math.floor(n / 2)], c = palette();
  chart("exposureChart", {
    type: "line",
    data: { datasets: [{ data: points, borderColor: c[1], backgroundColor: c[1] + "33", fill: true, stepped: true, pointRadius: 0 }] },
    options: {
      plugins: { legend: { display: false }, tooltip: { intersect: false, mode: "nearest", axis: "x", callbacks: {
        title: (items) => `CVE public for more than ${fmt.format(items[0].parsed.x)} days`,
        label: (ctx) => `${ctx.parsed.y.toFixed(1)}% of findings (${Math.round(ctx.parsed.y * n / 100)} of ${n})` } } },
      scales: { x: { type: "linear", min: 0, max: Math.ceil(max / 365) * 365, ticks: { stepSize: 365, callback: (v) => `${v / 365}y` },
                     title: { display: true, text: "Time the CVE had been public at collection (years)" } },
                y: { min: 0, max: 100, title: { display: true, text: "% of findings" } } },
    },
  });
  document.getElementById("exposureNote").textContent =
    `Median ${fmt.format(median)} days; ${share(365).toFixed(0)}% had been public for a year or more, and ${share(1825).toFixed(0)}% for five years or more. `
    + "Days from the CVE's publication to the collection date (queries/aql_cve_age.aql, unbucketed).";
}

function renderReachTable() {
  const t = DATA.reachability.tables[document.getElementById("reachTable").value];
  document.getElementById("reachTitle").textContent = t.title;
  const numeric = t.columns.map((_, i) => t.rows.every((r) => /^[\d.,%-]+$/.test(r[i])));
  document.getElementById("reachDetail").innerHTML =
    `<thead><tr>${t.columns.map((c, i) => `<th class="${numeric[i] ? "num" : ""}">${c}</th>`).join("")}</tr></thead>` +
    `<tbody>${t.rows.map((r) => `<tr>${r.map((v, i) => `<td class="${numeric[i] ? "num" : ""}">${v}</td>`).join("")}</tr>`).join("")}</tbody>`;
}

// ---------- tests ----------
const p = (v) => `<span class="${v < 0.05 ? "sig" : ""}">${v < 0.0001 ? "&lt;0.0001" : v}</span>`;

function tests() {
  const rt = DATA.tests.reachability_tests;
  const rows = [];
  const add = (cmp, name, t) => {
    const effect = t.cramers_v !== undefined ? `V = ${t.cramers_v}` : `r = ${t.rank_biserial_r}`;
    const medians = t.medians ? `${t.medians[0]} vs. ${t.medians[1]}` : "";
    rows.push(`<tr><td>${cmp}</td><td>${name}</td><td>${t.test}</td><td class="num">${t.n}</td><td class="num">${p(t.p)}</td><td>${effect}</td><td>${medians}</td></tr>`);
  };
  const A = rt.A_reachable_vs_always_reachable, B = rt.B_confirmed_vs_unreachable;
  add("reachable vs. always reachable", "Severity", A.severity);
  add("", "Attack vector (distinct CVEs)", A.attack_vector_distinct_cves);
  add("", "CVE age (days)", A.cve_age_days);
  add("", "EPSS score", A.epss);
  add("confirmed reachable vs. unreachable", "Severity", B.severity);
  add("", "Attack vector", B.attack_vector);
  add("", "CVE age (days)", B.cve_age_days);
  add("", "EPSS score", B.epss);
  add("confirmed reachable", "Attack vector × severity", rt.C_confirmed_attack_vector_x_severity);
  document.getElementById("statsTable").innerHTML =
    "<thead><tr><th>Comparison</th><th>Variable</th><th>Test</th><th class='num'>n</th><th class='num'>p</th><th>Effect size</th><th>Medians</th></tr></thead>" +
    `<tbody>${rows.join("")}</tbody>`;

  const cx = DATA.tests.complexity, ce = DATA.tests.centrality;
  const props = [
    ["C1", "Declared dependencies vs. dependency findings", cx.C1_deps_vs_dependency_findings],
    ["C2", "Lines of code vs. CodeQL findings", cx.C2_loc_vs_code_findings],
    ["C2", "Lines of code vs. findings per kLOC", cx.C2_loc_vs_findings_per_kloc],
    ["C3a", "Libraries declaring a dependency vs. its CVEs", ce.C3a_package_repos_vs_cves],
    ["C3b", "Downloads vs. dependency findings", ce.C3b_downloads_vs_dependency_findings],
    ["C3b", "Downloads vs. reachable findings", ce.C3b_downloads_vs_reachable_findings],
    ["C3b", "Dependents vs. dependency findings", ce.C3b_dependents_vs_dependency_findings],
    ["C3b", "Dependents vs. reachable findings", ce.C3b_dependents_vs_reachable_findings],
  ];
  document.getElementById("complexTable").innerHTML =
    "<thead><tr><th>Prop.</th><th>Variables</th><th class='num'>n</th><th class='num'>ρ</th><th class='num'>p</th></tr></thead>" +
    `<tbody>${props.map(([k, v, t]) => `<tr><td>${k}</td><td>${v}</td><td class="num">${t.n}</td><td class="num">${t.rho}</td><td class="num">${p(t.p)}</td></tr>`).join("")}</tbody>`;

  const mb = DATA.tests.maintainer_behavior, cas = DATA.tests.cascade;
  kpis("behaviorKpis", [
    [fmt.format(mb.dependabot_prs), `Dependabot pull requests in ${mb.with_dependabot_prs} repositories`],
    [`ρ = ${mb.P5_merge_rate_vs_exposure.rho}`, "merge rate vs. vulnerable dependencies (P5)"],
    [`${(100 * cas.cves_in_2plus_repos / cas.cves).toFixed(1)}%`, `of ${fmt.format(cas.cves)} CVEs affect 2+ libraries`],
    [`${cas.repositories_covered_by_top_packages} of ${cas.repositories_with_alerts}`, "libraries whose vulnerable dependencies come from 5 packages"],
  ]);
}

// ---------- theme ----------
// Charts and graphs read the colors when drawn, so a theme change reloads the page (same tab, via the hash).
(function themeSwitch() {
  const current = document.documentElement.dataset.theme || "auto";
  document.querySelectorAll("[data-theme-choice]").forEach((b) => {
    b.setAttribute("aria-pressed", b.dataset.themeChoice === current);
    b.addEventListener("click", () => {
      const choice = b.dataset.themeChoice;
      try { choice === "auto" ? localStorage.removeItem("theme") : localStorage.setItem("theme", choice); } catch (e) {}
      if (choice === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = choice;
      location.reload();
    });
  });
})();

// ---------- boot ----------
// The standalone build (explorer.html) inlines the data as window.__DATA__.
const loadData = window.__DATA__ ? Promise.resolve(window.__DATA__) : fetch("site/data.json", { cache: "no-cache" }).then((r) => r.json());
loadData.then((d) => {
  DATA = d;
  document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => showTab(b.dataset.tab)));
  const start = location.hash.slice(1);
  const TABS = ["overview", "corpus", "cwe", "reach", "tests", "ckg", "supply", "assess", "responses", "readiness", "report", "ethics"];
  showTab(TABS.includes(start) ? start : "overview");
  // Links and the back button change only the hash: follow them to the matching tab.
  window.addEventListener("hashchange", () => {
    const tab = location.hash.slice(1);
    if (TABS.includes(tab) && !document.getElementById(tab).classList.contains("active")) showTab(tab);
  });
});
