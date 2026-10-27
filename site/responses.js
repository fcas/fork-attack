// Maintainer-responses tab: aggregated tone of the replies to the disclosure campaign.
// Only the aggregates the article reports are shown: no project, person, or quotation.
const TONE = { Positive: "--c3", Neutral: "--c6", Negative: "--c2" };

function responsesTab() {
  const R = DATA.responses, rx = R.reaction;
  kpis("respKpis", [
    [`${(100 * rx.any_reaction / rx.public_issues).toFixed(1)}%`, `of ${rx.public_issues} public issues drew a human reaction (median ${rx.median_hours_any} h)`],
    [`${(100 * rx.member_reaction / rx.public_issues).toFixed(1)}%`, `drew a reaction from a project member (median ${rx.median_hours_member} h)`],
    [`${(100 * rx.private_reaction / rx.private_sent).toFixed(1)}%`, `of ${rx.private_sent} private reports had a visible reaction at the same snapshot`],
    [`${R.p4.active_reacting_pct}% vs. ${R.p4.inactive_reacting_pct}%`, "of active vs. inactive projects reacted (P4)"],
  ]);

  // Sentiment map: rows are who replied, columns the coded tone; color intensity is the share of the row.
  const tones = Object.keys(TONE);
  let html = `<div class="heat"><div class="hd"></div>${tones.map((t) => `<div class="hd">${t}</div>`).join("")}`;
  for (const [who, counts] of Object.entries(R.polarity)) {
    const total = Object.values(counts).reduce((a, b) => a + b, 0);
    html += `<div class="rowh">${who}</div>`;
    for (const t of tones) {
      const n = counts[t], share = total ? n / total : 0;
      const color = css(TONE[t]);
      html += `<div class="cell" style="background:${color}${Math.round(25 + share * 200).toString(16).padStart(2, "0")}">`
        + `<b>${n}</b>${total ? Math.round(100 * share) : 0}%</div>`;
    }
  }
  document.getElementById("sentimentMap").innerHTML = html + "</div>";

  document.getElementById("transitions").innerHTML = R.transitions.map(([from, to, n]) =>
    `<div class="flow"><span class="pill" style="background:${css(from.startsWith("Neutral or") ? "--c6" : TONE[from])}">${from}</span>`
    + `<span class="arrow"><span>${n} project${n > 1 ? "s" : ""}</span></span>`
    + `<span class="pill" style="background:${css(TONE[to])}">${to}</span></div>`).join("")
    + "<p class='note'>Detail helped only when it fit the project's threat model.</p>";

  document.getElementById("silent").innerHTML = `<div class="kpis">${Object.entries(R.silent)
    .map(([k, v]) => `<div class="kpi"><b>${v}</b><span>${k}</span></div>`).join("")}</div>`;

  document.getElementById("categories").innerHTML = R.categories
    .map(([name, text]) => `<div class="cat"><b>${name}</b><span class="muted">${text}</span></div>`).join("");

  timeline();

  const outcomes = R.private_outcomes, c = palette();
  chart("privateChart", {
    type: "bar",
    data: { labels: Object.keys(outcomes), datasets: [{ data: Object.values(outcomes), backgroundColor: [c[5], c[1], c[2]] }] },
    options: { indexAxis: "y", plugins: { legend: { display: false } } },
  });
}

// Notifications sent per day (bars) and the cumulative first human reactions (lines), GitHub channels only.
function timeline() {
  const T = DATA.campaign, c = palette();
  const day = (d) => new Date(`${d}T12:00:00Z`).toLocaleDateString("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
  const cumulative = (xs) => xs.map((_, i) => xs.slice(0, i + 1).reduce((a, b) => a + b, 0));
  const sentColors = [c[0], c[3]], lineColors = [c[2], c[4], c[1]];
  chart("timelineChart", {
    data: {
      labels: T.days.map(day),
      datasets: [
        ...Object.entries(T.sent).map(([label, xs], i) => ({ type: "bar", label: `Sent: ${label.toLowerCase()}`, data: xs, backgroundColor: sentColors[i], stack: "sent", yAxisID: "y" })),
        ...Object.entries(T.reactions).map(([label, xs], i) => ({ type: "line", label: `Reacted (cumulative): ${label.toLowerCase()}`, data: cumulative(xs), borderColor: lineColors[i], backgroundColor: lineColors[i], yAxisID: "y2", tension: 0.2 })),
      ],
    },
    options: {
      scales: {
        x: { stacked: true },
        y: { stacked: true, title: { display: true, text: "Notifications sent" } },
        y2: { position: "right", beginAtZero: true, grid: { drawOnChartArea: false }, title: { display: true, text: "Notifications with a human reaction" } },
      },
    },
  });
  const sent = Object.values(T.sent).flat().reduce((a, b) => a + b, 0);
  const reacted = Object.values(T.reactions).flat().reduce((a, b) => a + b, 0);
  document.getElementById("timelineNote").textContent =
    `${sent} notifications went out through GitHub between ${day(T.days[0])} and ${day(T.days[3])}; ${reacted} drew a first human reaction by ${day(T.checked)}, most of them while the campaign was still being sent. `
    + "Reactions: a project member's comment or closure of a public issue, a community member's comment, or a maintainer closing or accepting a private report. Bots, automatic replies, and e-mails (whose replies carry no timestamp in the dataset) are left out. Aggregated from the GitHub API on " + day(T.checked) + ", so it includes replies the article's coding does not.";
}
