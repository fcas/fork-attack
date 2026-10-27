// Knowledge-graph tab: a schema view (node classes and relation types) and a
// neighborhood explorer over the whole CKG exported to site/ckg.json.
// Rendering: d3-force simulation drawn on a canvas, with zoom, pan, and drag.
const CKG_COLORS = {
  repositories: "#2f6fb3", commits: "#8c99a5", dependencies: "#5fa0a0", cwes: "#c2571a", cves: "#b3261e",
  cpes: "#a08060", capecs: "#8a5cb8", attack_techniques: "#5b3f8f", github_security_advisories: "#d08c2a",
  owasp: "#2e7d4f", codeql_rules: "#3c8dbc", semgrep_rules: "#e06c75", semgrep_sast_rules: "#d4a017",
};
const CLASS_NAMES = {
  repositories: "Repository", commits: "Commit", dependencies: "Dependency", cwes: "CWE", cves: "CVE", cpes: "CPE",
  capecs: "CAPEC", attack_techniques: "ATT&CK technique", github_security_advisories: "GitHub advisory",
  owasp: "OWASP category", codeql_rules: "CodeQL rule", semgrep_rules: "Semgrep SSC finding",
  semgrep_sast_rules: "Semgrep SAST finding",
};
const MAX_NODES = 400;
let G, adjacency, view;

let resizeTimer;
window.addEventListener("resize", () => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => { if (G && document.getElementById("ckg").classList.contains("active")) renderCkg(); }, 250);
});

function ckgTab() {
  const status = document.getElementById("ckgStatus");
  status.textContent = "Loading the knowledge graph…";
  const load = window.__CKG__ ? Promise.resolve(window.__CKG__) : fetch("site/ckg.json", { cache: "no-cache" }).then((r) => r.json());
  load.then((g) => {
    G = g;
    adjacency = G.nodes.map(() => []);
    G.edges.forEach(([s, t], i) => { adjacency[s].push(i); adjacency[t].push(i); });
    status.textContent = `${G.nodes.length.toLocaleString("en-US")} nodes, ${G.edges.length.toLocaleString("en-US")} edges, ${G.classes.length} node classes, ${G.relations.length} relation types.`;
    buildFilters();
    buildSuggestions();
    document.getElementById("ckgMode").addEventListener("input", renderCkg);
    document.getElementById("ckgDepth").addEventListener("input", renderCkg);
    document.getElementById("ckgGo").addEventListener("click", renderCkg);
    document.getElementById("ckgQuery").addEventListener("keydown", (e) => { if (e.key === "Enter") renderCkg(); });
    document.querySelectorAll("[data-ckg-pick]").forEach((b) => b.addEventListener("click", () => {
      document.getElementById("ckgMode").value = "explore";
      document.getElementById("ckgQuery").value = b.dataset.ckgPick;
      renderCkg();
    }));
    renderCkg();
  });
}

function buildFilters() {
  const hidden = new Set(["cpes", "commits"]);
  document.getElementById("ckgFilters").innerHTML = G.classes.map((c) =>
    `<label class="chip"><input type="checkbox" value="${c}" ${hidden.has(c) ? "" : "checked"}> <span class="dot" style="background:${CKG_COLORS[c]}"></span>${CLASS_NAMES[c] || c}</label>`).join("");
  document.querySelectorAll("#ckgFilters input").forEach((i) => i.addEventListener("input", renderCkg));
}

function buildSuggestions() {
  const wanted = new Set(["repositories", "cves", "cwes", "capecs", "attack_techniques", "dependencies", "owasp"]);
  document.getElementById("ckgList").innerHTML = G.nodes
    .filter((n) => wanted.has(G.classes[n[0]])).map((n) => `<option value="${n[1]}">`).join("");
}

const shown = () => new Set([...document.querySelectorAll("#ckgFilters input:checked")].map((i) => i.value));

function renderCkg() {
  const mode = document.getElementById("ckgMode").value;
  document.getElementById("ckgExploreControls").style.display = mode === "explore" ? "flex" : "none";
  document.getElementById("ckgFilters").style.display = mode === "explore" ? "flex" : "none";
  if (mode === "schema") return draw(schemaGraph(), true);
  const q = document.getElementById("ckgQuery").value.trim().toLowerCase();
  // Exact matches first, preferring repositories (a library can also be a dependency of others).
  const exact = G.nodes.map((n, i) => i).filter((i) => G.nodes[i][1].toLowerCase() === q);
  const repo = exact.find((i) => G.classes[G.nodes[i][0]] === "repositories");
  const start = repo ?? exact[0] ?? G.nodes.findIndex((n) => n[1].toLowerCase().includes(q));
  if (!q || start < 0) { document.getElementById("ckgInfo").innerHTML = "<p class='muted'>No node matches this search.</p>"; return; }
  draw(neighborhood(start, Number(document.getElementById("ckgDepth").value)), false, start);
}

// Breadth-first neighborhood over the selected classes; commits are always traversed
// (they link repositories to findings) but only drawn when selected.
function neighborhood(start, depth) {
  const keep = shown();
  const level = new Map([[start, 0]]), used = new Set();
  let frontier = [start], capped = false;
  for (let d = 1; d <= depth && !capped; d++) {
    const next = [];
    // A hidden commit is a free hop: it is expanded within the same round (frontier grows while iterated).
    for (let k = 0; k < frontier.length; k++) {
      const v = frontier[k];
      for (const ei of adjacency[v]) {
        const [s, t] = G.edges[ei], u = s === v ? t : s;
        const cls = G.classes[G.nodes[u][0]];
        const free = cls === "commits" && !keep.has("commits");
        if (!keep.has(cls) && !free) continue;
        if (!level.has(u)) {
          if (level.size >= MAX_NODES) { capped = true; break; }
          level.set(u, free ? d - 1 : d);
          (free ? frontier : next).push(u);
        }
        used.add(ei);
      }
      if (capped) break;
    }
    frontier = next;
  }
  // Hidden commits: connect their visible neighbors directly so the picture stays connected.
  const visible = (i) => i === start || keep.has(G.classes[G.nodes[i][0]]);
  const nodes = [...level.keys()].filter(visible).map((i) => ({
    id: i, label: G.nodes[i][1], cls: G.classes[G.nodes[i][0]], start: i === start, level: level.get(i),
    degree: adjacency[i].length,
  }));
  const ids = new Set(nodes.map((n) => n.id)), links = [], seen = new Set();
  const link = (a, b, rel) => {
    const key = a < b ? `${a}-${b}` : `${b}-${a}`;
    if (a !== b && ids.has(a) && ids.has(b) && !seen.has(key)) { seen.add(key); links.push({ source: a, target: b, rel }); }
  };
  const viaHidden = new Map();  // hidden commit -> its visible neighbors
  used.forEach((ei) => {
    const [s, t, r] = G.edges[ei];
    if (ids.has(s) && ids.has(t)) return link(s, t, G.relations[r]);
    const [hidden, other] = ids.has(s) ? [t, s] : ids.has(t) ? [s, t] : [null, null];
    if (hidden === null) return;
    if (!viaHidden.has(hidden)) viaHidden.set(hidden, []);
    viaHidden.get(hidden).push(other);
  });
  // A hidden commit becomes a star: its visible neighbor closest to the start (the repository)
  // linked to each of the others, instead of linking every pair.
  viaHidden.forEach((others) => {
    const anchor = others.reduce((a, b) => (level.get(a) <= level.get(b) ? a : b));
    others.forEach((o) => link(anchor, o, "via commit"));
  });
  document.getElementById("ckgCount").textContent =
    `${nodes.length} nodes, ${links.length} links${capped ? ` (capped at ${MAX_NODES}; reduce the depth or the classes)` : ""}. Scroll to zoom, drag to pan or move nodes.`;
  return { nodes, links };
}

// Class-level view: one node per class (sized by count), one link per relation type.
function schemaGraph() {
  const count = {}, rel = {};
  G.nodes.forEach((n) => { count[n[0]] = (count[n[0]] || 0) + 1; });
  G.edges.forEach(([s, t, r]) => {
    const a = G.nodes[s][0], b = G.nodes[t][0];
    const key = a === b ? `${a}-${b}-self` : `${a}-${b}-${r}`;  // e.g. the 9 CWE hierarchy relations, merged
    rel[key] = (rel[key] || 0) + 1;
  });
  const nodes = G.classes.map((c, i) => ({ id: i, label: CLASS_NAMES[c] || c, cls: c, count: count[i] }));
  const links = Object.entries(rel).map(([key, n]) => {
    const [s, t, r] = key.split("-");
    const name = r === "self" ? `${CLASS_NAMES[G.classes[s]]} hierarchy` : G.relations[Number(r)];
    return { source: Number(s), target: Number(t), rel: name, count: n };
  });
  document.getElementById("ckgCount").textContent = "Node classes (size: number of nodes) and relation types. Hover a class to highlight its relations.";
  const rows = links.slice().sort((a, b) => b.count - a.count).map((l) =>
    `<tr><td>${l.rel}<br><span class="muted">${nodes[l.source].label} → ${nodes[l.target].label}</span></td><td class="num">${l.count.toLocaleString("en-US")}</td></tr>`).join("");
  document.getElementById("ckgInfo").innerHTML =
    "<p><b>Relation types</b> <span class='muted'>(edges)</span></p>" + `<table class="kv">${rows}</table>` +
    "<p class='muted'>Switch to <b>Explore a node</b> to see the neighborhood of a repository, CVE, CWE, CAPEC, ATT&amp;CK technique, or dependency.</p>";
  return { nodes, links };
}

function draw(graph, schema, start) {
  if (view) view.stop();
  const holder = document.getElementById("ckgView");
  holder.innerHTML = "";
  const width = holder.clientWidth, height = holder.clientHeight;
  const dpr = window.devicePixelRatio || 1;
  const canvas = document.createElement("canvas");
  canvas.width = width * dpr; canvas.height = height * dpr;
  canvas.style.width = `${width}px`; canvas.style.height = `${height}px`;
  holder.appendChild(canvas);
  const tip = document.createElement("div");
  tip.className = "ckgtip";
  holder.appendChild(tip);
  const ctx = canvas.getContext("2d");
  const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const text = css("--text"), line = css("--muted"), bg = css("--card");

  const radius = (d) => schema ? 10 + 7 * Math.log10(d.count + 1) : d.start ? 11 : 4 + Math.min(5, Math.log2(d.degree + 1));
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const sim = d3.forceSimulation(graph.nodes)
    .force("link", d3.forceLink(graph.links).id((d) => d.id).distance(schema ? 150 : 40).strength(schema ? 0.2 : 0.6))
    .force("charge", d3.forceManyBody().strength(schema ? -900 : -60).distanceMax(schema ? 800 : 300))
    .force("collide", d3.forceCollide().radius((d) => radius(d) + (schema ? 30 : 2)))
    .force("x", d3.forceX(0).strength(schema ? 0.12 : 0.04))
    .force("y", d3.forceY(0).strength(schema ? 0.12 : 0.04))
    .alphaDecay(schema ? 0.03 : 0.045);
  if (!schema && start !== undefined) { const s = nodeById.get(start); s.fx = 0; s.fy = 0; }

  let transform = d3.zoomIdentity.translate(width / 2, height / 2).scale(schema ? 0.8 : 1);
  let hover = null;
  const neighbors = new Map(graph.nodes.map((n) => [n, new Set()]));
  graph.links.forEach((l) => { neighbors.get(l.source).add(l.target); neighbors.get(l.target).add(l.source); });

  function render() {
    ctx.save();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.fillStyle = bg; ctx.fillRect(0, 0, width, height);
    ctx.translate(transform.x, transform.y); ctx.scale(transform.k, transform.k);
    const lit = hover ? neighbors.get(hover) : null;
    for (const l of graph.links) {
      const on = hover && (l.source === hover || l.target === hover);
      ctx.strokeStyle = line;
      ctx.globalAlpha = hover ? (on ? 0.9 : 0.06) : schema ? 0.5 : 0.25;
      ctx.lineWidth = (schema ? 1 + Math.log10(l.count) : 0.8) / Math.sqrt(transform.k);
      ctx.beginPath(); ctx.moveTo(l.source.x, l.source.y); ctx.lineTo(l.target.x, l.target.y); ctx.stroke();
      if (schema && on) {
        ctx.globalAlpha = 1; ctx.fillStyle = text; ctx.font = `${11 / transform.k}px system-ui`;
        ctx.fillText(`${l.rel} (${l.count.toLocaleString("en-US")})`, (l.source.x + l.target.x) / 2, (l.source.y + l.target.y) / 2);
      }
    }
    for (const n of graph.nodes) {
      const dim = hover && n !== hover && !lit.has(n);
      ctx.globalAlpha = dim ? 0.15 : 1;
      ctx.fillStyle = CKG_COLORS[n.cls];
      ctx.beginPath(); ctx.arc(n.x, n.y, radius(n), 0, 2 * Math.PI); ctx.fill();
      if (n.start || n === hover) { ctx.lineWidth = 2 / transform.k; ctx.strokeStyle = text; ctx.stroke(); }
    }
    ctx.globalAlpha = 1;
    for (const n of graph.nodes) {  // labels after all nodes, so no node covers them
      const dim = hover && n !== hover && !lit.has(n);
      const labelled = schema || n === hover;  // explore view: label only the node under the mouse
      if (labelled && !dim) {
        ctx.fillStyle = text; ctx.textAlign = "center";
        ctx.font = `${(schema ? 13 : n.start ? 12 : 10) / transform.k}px system-ui`;
        const label = [schema ? `${n.label} (${n.count.toLocaleString("en-US")})` : n.label, n.x, n.y + radius(n) + 12 / transform.k];
        ctx.lineJoin = "round"; ctx.lineWidth = 3 / transform.k; ctx.strokeStyle = bg;  // halo for contrast
        ctx.strokeText(...label); ctx.fillText(...label);
      }
    }
    ctx.restore();
  }
  sim.on("tick", render);

  const find = (event) => {
    const [mx, my] = d3.pointer(event, canvas);
    const [x, y] = transform.invert([mx, my]);
    let best = null, bestD = Infinity;
    for (const n of graph.nodes) {
      const d = Math.hypot(n.x - x, n.y - y);
      if (d < radius(n) + 4 / transform.k && d < bestD) { best = n; bestD = d; }
    }
    return best;
  };
  const sel = d3.select(canvas);
  sel.call(d3.drag()
    .container(canvas)
    .subject((event) => find(event.sourceEvent))  // null on empty space, so the press falls through to pan
    .on("start", (event) => {
      if (!event.active) sim.alphaTarget(0.2).restart();
      event.subject.fx = event.subject.x; event.subject.fy = event.subject.y;
    })
    .on("drag", (event) => {
      const [x, y] = transform.invert(d3.pointer(event.sourceEvent, canvas));
      event.subject.fx = x; event.subject.fy = y;
    })
    .on("end", (event) => {
      if (!event.active) sim.alphaTarget(0);
      if (!event.subject.start) { event.subject.fx = null; event.subject.fy = null; }
    }));
  const zoom = d3.zoom().scaleExtent([0.1, 8])
    .filter((event) => event.type === "wheel" || !find(event))  // pan on empty space; nodes are dragged
    .on("zoom", (event) => { transform = event.transform; render(); });
  sel.call(zoom).call(zoom.transform, transform).on("dblclick.zoom", null);
  // Fit the whole layout in view as it settles, unless the user has zoomed or panned meanwhile.
  let userMoved = false;
  canvas.addEventListener("wheel", () => { userMoved = true; }, { passive: true });
  canvas.addEventListener("mousedown", () => { userMoved = true; });
  const fit = () => {
    if (userMoved || !graph.nodes.length) return;
    const xs = graph.nodes.map((n) => n.x), ys = graph.nodes.map((n) => n.y);
    const pad = schema ? 90 : 30;
    const x0 = Math.min(...xs) - pad, x1 = Math.max(...xs) + pad, y0 = Math.min(...ys) - pad, y1 = Math.max(...ys) + pad;
    const k = Math.min(2, width / (x1 - x0), height / (y1 - y0));
    sel.call(zoom.transform, d3.zoomIdentity.translate(width / 2 - k * (x0 + x1) / 2, height / 2 - k * (y0 + y1) / 2).scale(k));
  };
  let ticks = 0;
  sim.on("tick.fit", () => { if (++ticks % 30 === 0) fit(); });
  sim.on("end", fit);
  sel.on("mousemove", (event) => {
    const n = find(event);
    if (n !== hover) { hover = n; render(); }
    canvas.style.cursor = n ? "pointer" : "grab";
    if (n) {
      tip.style.display = "block";
      tip.style.left = `${event.offsetX + 12}px`; tip.style.top = `${event.offsetY + 12}px`;
      tip.textContent = schema ? `${n.label}: ${n.count.toLocaleString("en-US")} nodes` : `${n.label} · ${CLASS_NAMES[n.cls]}`;
    } else tip.style.display = "none";
  });
  sel.on("mouseleave", () => { hover = null; tip.style.display = "none"; render(); });
  sel.on("click", (event) => { const n = find(event); if (n && !schema) details(n.id); });
  sel.on("dblclick", (event) => {
    const n = find(event);
    if (!n || schema) return;
    event.stopPropagation();
    document.getElementById("ckgQuery").value = n.label;
    renderCkg();
  });
  view = sim;
  if (!schema && start !== undefined) details(start);
}

function details(i) {
  const [ci, label, info] = G.nodes[i];
  const cls = G.classes[ci];
  const degree = adjacency[i].length;
  const rows = Object.entries(info || {}).map(([k, v]) => `<tr><th>${k}</th><td>${v}</td></tr>`).join("");
  const link = cls === "cves" ? `<a href="https://nvd.nist.gov/vuln/detail/${label}" target="_blank" rel="noopener">NVD</a>`
    : cls === "cwes" ? `<a href="https://cwe.mitre.org/data/definitions/${label.replace("CWE-", "")}.html" target="_blank" rel="noopener">MITRE</a>`
    : cls === "capecs" ? `<a href="https://capec.mitre.org/data/definitions/${label.replace("CAPEC-", "")}.html" target="_blank" rel="noopener">MITRE</a>`
    : cls === "attack_techniques" ? `<a href="https://attack.mitre.org/techniques/${label.replace(".", "/")}/" target="_blank" rel="noopener">MITRE ATT&amp;CK</a>` : "";
  const byClass = {};
  adjacency[i].forEach((ei) => {
    const [s, t] = G.edges[ei], u = s === i ? t : s;
    const c = G.classes[G.nodes[u][0]];
    byClass[c] = (byClass[c] || 0) + 1;
  });
  const neighbours = Object.entries(byClass).sort((a, b) => b[1] - a[1])
    .map(([c, n]) => `<span class="chip"><span class="dot" style="background:${CKG_COLORS[c]}"></span>${CLASS_NAMES[c] || c}: ${n}</span>`).join(" ");
  document.getElementById("ckgInfo").innerHTML =
    `<p><span class="dot" style="background:${CKG_COLORS[cls]}"></span><b>${label}</b><br><span class="muted">${CLASS_NAMES[cls] || cls} · ${degree} edges ${link ? "· " + link : ""}</span></p>` +
    (rows ? `<table class="kv">${rows}</table>` : "") +
    `<p>${neighbours}</p>` +
    "<p class='muted'>Hover to highlight neighbors; double-click a node to re-center the view on it.</p>";
}
