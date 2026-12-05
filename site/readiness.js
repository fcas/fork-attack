// Readiness tab: disclosure readiness of the 207 non-archived repositories with findings, by
// segment (site/data.json, readiness, from the TOE dataset), next to the TOE propositions as the
// article tests them.
const READY_MEASURES = [
  ["pvr", "Private vulnerability reporting"], ["security_md", "Security policy (SECURITY.md)"],
  ["formal_channel", "Any formal channel"], ["member_reacted", "Member reacted to the public notification"],
];
const PROPOSITIONS = [
  ["P1", "Organization", "Projects with greater organizational capacity (contributors, organization ownership, activity) adopt disclosure practices more often.", "Supported", "lower"],
  ["P2", "Environment", "Projects under greater external dependence (dependents, downloads) adopt them more often.", "Only bivariately: the effect disappears once organizational capacity is controlled for", "monitor"],
  ["P3", "Technology", "Projects with greater technical exposure (known CVEs in dependencies, findings) adopt them more often.", "Not supported", "mitigate"],
  ["P4", "Response", "Projects with greater organizational capacity react more often to a security notification.", "Partially supported: every member reaction came from an active project", "monitor"],
  ["P5", "Maintenance behavior", "Projects that merge automated dependency updates, and do so quickly, have fewer known vulnerabilities in their dependencies.", "Partially supported: merging matters (ρ = −0.44), speed and mere use of the tool do not", "monitor"],
];

function readinessTab() {
  const segs = DATA.readiness.segments, all = segs[0][1];
  kpis("readyKpis", [
    [`${all.pvr}%`, "accept private vulnerability reports"],
    [`${all.security_md}%`, "publish a security policy"],
    [`${all.formal_channel}%`, "offer at least one formal channel"],
    [`${all.member_reacted}%`, `of the ${all.notified} notified through a public issue drew a project member's reaction`],
  ]);
  const c = palette(), colors = [c[0], c[3], c[2], c[1]];
  const rows = segs.slice(1);
  chart("readyChart", {
    type: "bar",
    data: {
      labels: rows.map(([name]) => name),
      datasets: READY_MEASURES.map(([k, label], i) => ({ label, backgroundColor: colors[i], data: rows.map(([, s]) => s[k]) })),
    },
    options: { indexAxis: "y", scales: { x: { max: Math.min(100, 10 * Math.ceil(Math.max(...rows.flatMap(([, s]) => READY_MEASURES.map(([k]) => s[k] || 0))) / 10) + 10), title: { display: true, text: "% of the segment" } } } },
  });
  document.getElementById("readyTable").innerHTML =
    `<thead><tr><th>Segment</th><th class="num">Repositories</th>${READY_MEASURES.map(([, l]) => `<th class="num">${l}</th>`).join("")}</tr></thead>`
    + `<tbody>${segs.map(([name, s]) => `<tr><td>${name}</td><td class="num">${s.n}</td>${READY_MEASURES.map(([k]) =>
      `<td class="num">${s[k] === null ? "—" : `${s[k]}%`}${k === "member_reacted" ? ` <span class="muted">of ${s.notified}</span>` : ""}</td>`).join("")}</tr>`).join("")}</tbody>`;
  document.getElementById("readyProps").innerHTML = PROPOSITIONS.map(([id, ctx, text, verdict, tone]) =>
    `<div class="verdict ${tone}"><span class="muted">${id} · ${ctx}</span><b>${verdict.split(":")[0]}</b><p class="why">${text}</p>`
    + `<p>${verdict.includes(":") ? ((t) => t[0].toUpperCase() + t.slice(1))(verdict.split(":").slice(1).join(":").trim()) + "." : ""}</p></div>`).join("");
}
