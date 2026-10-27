// Supply-chain tab: which corpus libraries declare which others as dependencies,
// drawn as a directed d3-force network on a canvas, plus the shared vulnerable hubs.
let SUPPLY, supplySim;

function supplyTab() {
  const load = window.__SUPPLY__ ? Promise.resolve(window.__SUPPLY__) : fetch("site/supply.json", { cache: "no-cache" }).then((r) => r.json());
  load.then((d) => {
    SUPPLY = d;
    const lib = new Map(d.libraries.map((l) => [l.repo, l]));
    const dependents = new Map(), dependsOn = new Map();
    d.edges.forEach(([a, b]) => {
      (dependents.get(b) || dependents.set(b, []).get(b)).push(a);
      (dependsOn.get(a) || dependsOn.set(a, []).get(a)).push(b);
    });
    SUPPLY.lib = lib; SUPPLY.dependents = dependents; SUPPLY.dependsOn = dependsOn;

    const connected = new Set(d.edges.flat());
    const withVuln = d.libraries.filter((l) => l.vulnerable.length).length;
    const top = [...dependents.entries()].sort((a, b) => b[1].length - a[1].length);
    kpis("supplyKpis", [
      [fmt.format(d.edges.length), "dependency links between corpus libraries"],
      [`${connected.size} of ${d.libraries.length}`, "libraries depend on, or are depended on by, another"],
      [`${top[0][0].split("/")[1]}: ${top[0][1].length}`, "most depended-upon library (dependents in the corpus)"],
      [`${withVuln}`, "libraries declaring a dependency with a known vulnerability"],
    ]);

    const c = palette();
    chart("hubChart", {
      type: "bar",
      data: { labels: top.slice(0, 15).map(([r]) => r.split("/")[1]), datasets: [{ data: top.slice(0, 15).map(([, v]) => v.length), backgroundColor: c[0] }] },
      options: { indexAxis: "y", plugins: { legend: { display: false } }, scales: { y: { ticks: { autoSkip: false } } } },
    });
    const shared = {};
    d.libraries.forEach((l) => l.vulnerable.forEach((p) => { shared[p] = (shared[p] || 0) + 1; }));
    const vtop = Object.entries(shared).sort((a, b) => b[1] - a[1]).slice(0, 15);
    chart("vulnHubChart", {
      type: "bar",
      data: { labels: vtop.map(([p]) => p), datasets: [{ data: vtop.map(([, n]) => n), backgroundColor: c[1] }] },
      options: { indexAxis: "y", scales: { y: { ticks: { autoSkip: false } } }, plugins: { legend: { display: false },
        tooltip: { callbacks: { afterLabel: (ctx) => `${d.advisories[vtop[ctx.dataIndex][0]] || 0} GitHub advisories` } } } },
    });

    document.getElementById("supplyList").innerHTML = [...connected].map((r) => `<option value="${r.split("/")[1]}">`).join("");
    ["supplyMode", "supplyColor"].forEach((id) => document.getElementById(id).addEventListener("input", drawSupply));
    document.getElementById("supplyQuery").addEventListener("change", () => {
      const q = document.getElementById("supplyQuery").value.trim().toLowerCase();
      const hit = [...lib.keys()].find((r) => r.split("/")[1].toLowerCase() === q) || [...lib.keys()].find((r) => r.toLowerCase().includes(q));
      if (hit) { supplyFocus = hit; drawSupply(); supplyDetails(hit); }
    });
    drawSupply();
    supplyDetails(top[0][0]);
    cascadeSetup();
  });
}

// ---------- cascade simulator ----------
const normPkg = (p) => (p || "").toLowerCase().replace(/[-_.]+/g, "-");

function cascadeSetup() {
  const packages = new Set();
  SUPPLY.libraries.forEach((l) => l.vulnerable.forEach((p) => packages.add(p)));
  document.getElementById("cascadeList").innerHTML = [...packages].sort().map((p) => `<option value="${p}">`).join("");
  const input = document.getElementById("cascadeQuery");
  input.addEventListener("change", renderCascade);
  document.querySelectorAll("[data-cascade-pick]").forEach((b) => b.addEventListener("click", () => { input.value = b.dataset.cascadePick; renderCascade(); }));
  input.value = "torch";
  // Confirmed-reachable vulnerable packages per repository, for the shipped-code view.
  loadFindings().then((f) => {
    SUPPLY.reachable = new Map();
    f.ssc.filter((x) => CONFIRMED.includes(x[2]) && x[6]).forEach((x) => {
      const repo = f.repos[x[0]];
      (SUPPLY.reachable.get(repo) || SUPPLY.reachable.set(repo, new Set()).get(repo)).add(normPkg(x[6]));
    });
    renderCascade();
  });
}

function renderCascade() {
  if (!SUPPLY || !SUPPLY.reachable) return;
  const pkg = normPkg(document.getElementById("cascadeQuery").value.trim());
  const out = document.getElementById("cascadeResult");
  if (!pkg) { out.innerHTML = ""; return; }
  const exposed = (l) => shipped() ? (SUPPLY.reachable.get(l.repo) || new Set()).has(pkg) : l.vulnerable.some((p) => normPkg(p) === pkg);
  const waves = [SUPPLY.libraries.filter(exposed).map((l) => l.repo)];
  const seen = new Set(waves[0]);
  while (waves[waves.length - 1].length) {
    const next = [];
    waves[waves.length - 1].forEach((r) => (SUPPLY.dependents.get(r) || []).forEach((d) => { if (!seen.has(d)) { seen.add(d); next.push(d); } }));
    waves.push(next);
  }
  waves.pop();
  if (!waves.length) {
    out.innerHTML = `<p class="muted">No corpus library ${shipped() ? "has a confirmed-reachable vulnerability in" : "declares a known-vulnerable version of"} <b>${pkg}</b>.</p>`;
    return;
  }
  const downloads = [...seen].reduce((s, r) => s + (SUPPLY.lib.get(r)?.downloads || 0), 0);
  const name = (r) => `<a href="#" data-lib="${r}">${r.split("/")[1]}</a>`;
  out.innerHTML = `<div class="kpis">`
    + `<div class="kpi"><b>${waves[0].length}</b><span>libraries ${shipped() ? "reach vulnerable code of" : "declare a vulnerable version of"} ${pkg} (wave 1)</span></div>`
    + `<div class="kpi"><b>${seen.size - waves[0].length}</b><span>${waves.length > 1 ? `more corpus libraries depend on them (${waves.length > 2 ? `waves 2–${waves.length}` : "wave 2"})` : "other corpus libraries depend on them"}</span></div>`
    + `<div class="kpi"><b>${fmt.format(downloads)}</b><span>monthly PyPI downloads of all exposed libraries</span></div></div>`
    + waves.map((w, i) => `<p><b>Wave ${i + 1}</b> (${w.length})<br>${w.sort().map(name).join(", ")}</p>`).join("");
  out.querySelectorAll("[data-lib]").forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault(); supplyFocus = a.dataset.lib; drawSupply(); supplyDetails(a.dataset.lib);
    document.getElementById("supplyView").scrollIntoView({ behavior: "smooth", block: "center" });
  }));
}

let supplyFocus = null;

function drawSupply() {
  if (supplySim) supplySim.stop();
  const d = SUPPLY, mode = document.getElementById("supplyMode").value, colorBy = document.getElementById("supplyColor").value;
  // Default view: hubs (3+ dependents) and the libraries that depend on them; "all" shows every connected library.
  const hubs = new Set([...d.dependents.entries()].filter(([, v]) => v.length >= 3).map(([k]) => k));
  const edges = d.edges.filter(([a, b]) => mode === "all" || hubs.has(b) || (supplyFocus && (a === supplyFocus || b === supplyFocus)));
  const ids = new Set(edges.flat());
  if (supplyFocus) ids.add(supplyFocus);
  const nodes = [...ids].map((repo) => ({ id: repo, l: d.lib.get(repo), indeg: (d.dependents.get(repo) || []).length }));
  const links = edges.map(([a, b]) => ({ source: a, target: b }));

  const holder = document.getElementById("supplyView");
  holder.innerHTML = "";
  const width = holder.clientWidth, height = holder.clientHeight, dpr = window.devicePixelRatio || 1;
  const canvas = document.createElement("canvas");
  canvas.width = width * dpr; canvas.height = height * dpr;
  holder.appendChild(canvas);
  const tip = document.createElement("div"); tip.className = "ckgtip"; holder.appendChild(tip);
  const ctx = canvas.getContext("2d");
  const text = css("--text"), line = css("--muted"), bg = css("--card"), pal = palette();
  const statusColor = { active: pal[2], stale: pal[1], archived: pal[5] };
  const color = (n) => colorBy === "status" ? statusColor[n.l.status]
    : n.l.vulnerable.length ? d3.interpolateOrRd(0.35 + Math.min(0.6, n.l.vulnerable.length / 20)) : pal[5];
  const radius = (n) => 3 + 2.2 * Math.sqrt(n.indeg);

  const sim = d3.forceSimulation(nodes)
    .force("link", d3.forceLink(links).id((n) => n.id).distance(45).strength(0.25))
    .force("charge", d3.forceManyBody().strength(-45).distanceMax(400))
    .force("collide", d3.forceCollide().radius((n) => radius(n) + 1.5))
    .force("x", d3.forceX(0).strength(0.05)).force("y", d3.forceY(0).strength(0.05))
    .alphaDecay(0.04);
  let transform = d3.zoomIdentity.translate(width / 2, height / 2).scale(0.9), hover = null, userMoved = false;
  const nbr = new Map(nodes.map((n) => [n, new Set()]));

  function render() {
    ctx.save(); ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.fillStyle = bg; ctx.fillRect(0, 0, width, height);
    ctx.translate(transform.x, transform.y); ctx.scale(transform.k, transform.k);
    const focus = hover || (supplyFocus && nodes.find((n) => n.id === supplyFocus));
    const lit = focus ? nbr.get(focus) : null;
    for (const l of links) {
      const on = focus && (l.source === focus || l.target === focus);
      ctx.globalAlpha = focus ? (on ? 0.85 : 0.04) : 0.18;
      ctx.strokeStyle = on && l.target === focus ? pal[0] : line;
      ctx.lineWidth = (on ? 1.4 : 0.7) / Math.sqrt(transform.k);
      ctx.beginPath(); ctx.moveTo(l.source.x, l.source.y); ctx.lineTo(l.target.x, l.target.y); ctx.stroke();
      if (on) {  // arrowhead toward the dependency
        const ang = Math.atan2(l.target.y - l.source.y, l.target.x - l.source.x), r = radius(l.target) + 2;
        const x = l.target.x - r * Math.cos(ang), y = l.target.y - r * Math.sin(ang), s = 5 / transform.k;
        ctx.fillStyle = ctx.strokeStyle; ctx.beginPath(); ctx.moveTo(x, y);
        ctx.lineTo(x - s * Math.cos(ang - 0.4), y - s * Math.sin(ang - 0.4));
        ctx.lineTo(x - s * Math.cos(ang + 0.4), y - s * Math.sin(ang + 0.4)); ctx.fill();
      }
    }
    for (const n of nodes) {
      const dim = focus && n !== focus && !lit.has(n);
      ctx.globalAlpha = dim ? 0.12 : 1;
      ctx.fillStyle = color(n);
      ctx.beginPath(); ctx.arc(n.x, n.y, radius(n), 0, 2 * Math.PI); ctx.fill();
      if (n === focus) { ctx.lineWidth = 2 / transform.k; ctx.strokeStyle = text; ctx.stroke(); }
    }
    ctx.globalAlpha = 1;
    for (const n of nodes) {  // labels after all nodes, so no node covers them
      const dim = focus && n !== focus && !lit.has(n);
      if (!dim && (n.indeg >= 12 || n === focus || (lit && lit.has(n) && transform.k > 0.9) || transform.k > 2.2)) {
        ctx.fillStyle = text; ctx.textAlign = "center";
        ctx.font = `${(n.indeg >= 12 || n === focus ? 11 : 9) / transform.k}px system-ui`;
        const label = [n.id.split("/")[1], n.x, n.y + radius(n) + 11 / transform.k];
        ctx.lineJoin = "round"; ctx.lineWidth = 3 / transform.k; ctx.strokeStyle = bg;  // halo for contrast
        ctx.strokeText(...label); ctx.fillText(...label);
      }
    }
    ctx.restore();
  }
  sim.on("tick", render);
  // forceLink has already replaced the ids in links by node objects.
  links.forEach((l) => { nbr.get(l.source).add(l.target); nbr.get(l.target).add(l.source); });

  const find = (event) => {
    const [x, y] = transform.invert(d3.pointer(event, canvas));
    let best = null, bd = Infinity;
    for (const n of nodes) { const dd = Math.hypot(n.x - x, n.y - y); if (dd < radius(n) + 4 / transform.k && dd < bd) { best = n; bd = dd; } }
    return best;
  };
  const sel = d3.select(canvas);
  sel.call(d3.drag().container(canvas).subject((e) => find(e.sourceEvent))
    .on("start", (e) => { userMoved = true; if (!e.active) sim.alphaTarget(0.2).restart(); e.subject.fx = e.subject.x; e.subject.fy = e.subject.y; })
    .on("drag", (e) => { const [x, y] = transform.invert(d3.pointer(e.sourceEvent, canvas)); e.subject.fx = x; e.subject.fy = y; })
    .on("end", (e) => { if (!e.active) sim.alphaTarget(0); e.subject.fx = null; e.subject.fy = null; }));
  const zoom = d3.zoom().scaleExtent([0.1, 8]).filter((e) => e.type === "wheel" || !find(e))
    .on("zoom", (e) => { transform = e.transform; render(); });
  sel.call(zoom).call(zoom.transform, transform).on("dblclick.zoom", null);
  canvas.addEventListener("wheel", () => { userMoved = true; }, { passive: true });
  canvas.addEventListener("mousedown", () => { userMoved = true; });
  sel.on("mousemove", (e) => {
    const n = find(e);
    if (n !== hover) { hover = n; render(); }
    canvas.style.cursor = n ? "pointer" : "grab";
    if (n) {
      tip.style.display = "block"; tip.style.left = `${e.offsetX + 12}px`; tip.style.top = `${e.offsetY + 12}px`;
      tip.textContent = `${n.id} · ${n.indeg} dependents in the corpus`;
    } else tip.style.display = "none";
  });
  sel.on("mouseleave", () => { hover = null; tip.style.display = "none"; render(); });
  sel.on("click", (e) => { const n = find(e); if (n) { supplyFocus = n.id; supplyDetails(n.id); render(); } });

  const fit = () => {
    if (userMoved || !nodes.length) return;
    const xs = nodes.map((n) => n.x), ys = nodes.map((n) => n.y);
    const x0 = Math.min(...xs) - 30, x1 = Math.max(...xs) + 30, y0 = Math.min(...ys) - 30, y1 = Math.max(...ys) + 30;
    const k = Math.min(2, width / (x1 - x0), height / (y1 - y0));
    sel.call(zoom.transform, d3.zoomIdentity.translate(width / 2 - k * (x0 + x1) / 2, height / 2 - k * (y0 + y1) / 2).scale(k));
  };
  let ticks = 0;
  sim.on("tick.fit", () => { if (++ticks % 30 === 0) fit(); });
  sim.on("end", fit);
  supplySim = sim;
  document.getElementById("supplyCount").textContent =
    `${nodes.length} libraries, ${links.length} links. Node size: dependents in the corpus. Hover or click to highlight; scroll to zoom; drag to pan or move nodes.`;
}

function supplyDetails(repo) {
  const d = SUPPLY, l = d.lib.get(repo);
  const list = (arr) => {
    if (!arr || !arr.length) return "<span class='muted'>none</span>";
    const sorted = arr.slice().sort((a, b) => a.split("/")[1].localeCompare(b.split("/")[1]));
    const shown = sorted.slice(0, 40).map((r) => `<a href="#" data-lib="${r}">${r.split("/")[1]}</a>`).join(", ");
    return sorted.length > 40 ? `${shown} <span class="muted">and ${sorted.length - 40} more</span>` : shown;
  };
  const vuln = l.vulnerable.length
    ? l.vulnerable.map((p) => `${p} <span class="muted">(${d.advisories[p] || 0} advisories)</span>`).join(", ") : "<span class='muted'>none known</span>";
  document.getElementById("supplyInfo").innerHTML =
    `<p><b>${repo}</b><br><span class="muted">${l.package || "no PyPI package"} · ${l.status === "stale" ? "inactive" : l.status} · ${fmt.format(l.downloads)} downloads/month</span></p>`
    + `<p><b>Used by</b> (${(d.dependents.get(repo) || []).length})<br>${list(d.dependents.get(repo))}</p>`
    + `<p><b>Depends on</b> (${(d.dependsOn.get(repo) || []).length})<br>${list(d.dependsOn.get(repo))}</p>`
    + `<p><b>Vulnerable dependencies</b> (${l.vulnerable.length})<br>${vuln}</p>`;
  document.querySelectorAll("#supplyInfo [data-lib]").forEach((a) => a.addEventListener("click", (e) => {
    e.preventDefault(); supplyFocus = a.dataset.lib; drawSupply(); supplyDetails(a.dataset.lib);
  }));
}
