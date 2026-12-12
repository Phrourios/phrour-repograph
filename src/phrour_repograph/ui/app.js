// PhrourRepograph UI. No framework, no network beyond this origin.
// Every value from the store is untrusted text: it goes into the page through textContent only.
"use strict";

const SEC = new Set(["rule", "control", "identity", "vulnerability", "service", "endpoint"]);
const KIND_COLOR = {
  endpoint: "#4fd6cf", service: "#4fd6cf", vulnerability: "#ff6b6b", rule: "#4fd6cf",
  control: "#4fd6cf", identity: "#4fd6cf", dependency: "#f7b83d", test: "#5fd38d",
  module: "#9fb4b8", function: "#c7d2d4", class: "#c7d2d4", file: "#55666a", doc: "#55666a",
  host: "#b48cff", container: "#b48cff", port: "#b48cff", image: "#b48cff", technique: "#ff9f6b",
};

function el(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === "class") node.className = v;
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return node;
}

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg; t.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.hidden = true; }, 5000);
}
window.onerror = (msg) => { toast("Page error: " + msg); };

async function api(route, params) {
  const qs = new URLSearchParams(params || {}).toString();
  const res = await fetch("/api/" + route + (qs ? "?" + qs : ""), { headers: { Accept: "application/json" } });
  const data = await res.json().catch(() => ({ error: "bad response" }));
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

// ---------- tabs ----------
let active = "overview";
document.querySelectorAll(".tabs button").forEach((b) => b.addEventListener("click", () => show(b.dataset.tab)));
function show(tab) {
  active = tab;
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("on", b.dataset.tab === tab));
  document.querySelectorAll(".pane").forEach((p) => p.classList.toggle("on", p.id === tab));
  location.hash = tab;
  ({ overview: loadOverview, network: loadNetwork, advisories: loadAdvisories, impact: loadRepos, explore: () => graphView.resize() })[tab]?.();
}

// ---------- overview ----------
let repos = {};
async function loadOverview() {
  try {
    const s = await api("stats");
    repos = s.repos || {};
    const meta = document.getElementById("meta");
    meta.textContent = `v${s.tool_version || "?"} · ontology ${s.ontology} · store ${s.store_sha256.slice(0, 12)}`;
    const counts = document.getElementById("counts");
    counts.replaceChildren();
    const total = Object.values(s.nodes).reduce((a, b) => a + b, 0);
    const edges = Object.values(s.edges).reduce((a, b) => a + b, 0);
    counts.append(card(s.files, "files"), card(total, "nodes"), card(edges, "edges"));
    for (const [kind, n] of Object.entries(s.nodes).sort((a, b) => b[1] - a[1])) counts.append(card(n, kind, SEC.has(kind)));
    const tbody = document.querySelector("#repos tbody");
    tbody.replaceChildren(...Object.entries(repos).map(([r, v]) => el("tr", {}, el("td", { class: "mono" }, r), el("td", {}, v.files), el("td", {}, v.nodes))));
    const lens = await api("lens", { limit: 50 });
    const box = document.getElementById("lens");
    box.replaceChildren();
    for (const [kind, items] of Object.entries(lens.groups)) {
      box.append(el("div", { class: "group" }, el("h3", {}, `${kind} (${items.length})`),
        ...items.map((n) => el("div", { class: "edge", onclick: () => openNode(n.key) }, el("span", { class: "key" }, n.name)))));
    }
    if (!box.children.length) box.append(el("p", { class: "muted" }, "No security nodes in this store yet."));
  } catch (e) { toast("Overview: " + e.message); }
}
function card(n, label, sec) { return el("div", { class: "card" + (sec ? " sec" : "") }, el("div", { class: "n" }, n), el("div", { class: "l" }, label)); }

// ---------- explore ----------
document.getElementById("search-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const q = document.getElementById("q").value.trim();
  if (!q) return;
  const mode = document.getElementById("mode").value;
  const list = document.getElementById("results");
  list.replaceChildren(el("li", { class: "muted" }, "Searching…"));
  try {
    const data = await api("search", { q, mode, limit: 40 });
    list.replaceChildren(...data.results.map((n) => el("li", { tabindex: "0", class: n.security ? "sec" : "", onclick: () => openNode(n.key) },
      el("span", { class: "kind" }, n.kind), el("span", {}, n.name || n.key),
      n.label === "ranked" ? el("span", { class: "score" }, "ranked " + n.score.toFixed(3)) : null)));
    if (!data.results.length) list.replaceChildren(el("li", { class: "muted" }, "No match."));
  } catch (e) { list.replaceChildren(); toast("Search: " + e.message); }
});

async function openNode(key) {
  if (active !== "explore") show("explore");
  try {
    const [hood, detail] = await Promise.all([api("neighborhood", { key, depth: 1, limit: 120 }), api("node", { key })]);
    graphView.load(hood);
    renderDetail(detail);
  } catch (e) { toast("Node: " + e.message); }
}

function renderDetail(d) {
  const box = document.getElementById("detail");
  const n = d.node;
  const edgeRow = (dir) => (e) => el("div", { class: "edge", onclick: () => openNode(e.node.key) },
    el("span", { class: "ek" }, (dir === "out" ? "→ " : "← ") + e.kind),
    el("span", { class: e.provenance === "inferred" ? "inferred" : "" }, e.node.name || e.node.key,
      e.provenance === "inferred" ? ` (inferred ${e.confidence})` : ""));
  box.replaceChildren(
    el("h3", {}, n.name || n.key),
    el("div", { class: "kind" + (n.security ? " sec" : "") }, n.kind + (n.security ? " · security" : "")),
    el("p", { class: "key" }, n.key),
    n.path ? el("p", { class: "mono muted" }, n.path + (n.line ? ":" + n.line : "")) : null,
    el("h2", {}, `Out (${d.out.length})`), ...d.out.map(edgeRow("out")),
    el("h2", {}, `In (${d.in.length})`), ...d.in.map(edgeRow("in")),
  );
}

// Deterministic force layout: seeded from the key hash, fixed iteration count.
function hash(s) { let h = 2166136261; for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return h >>> 0; }
const graphView = (() => {
  const canvas = document.getElementById("canvas");
  const ctx = canvas.getContext("2d");
  let nodes = [], edges = [], root = null, view = { x: 0, y: 0, k: 1 }, drag = null;

  function layout() {
    const byKey = new Map(nodes.map((n) => [n.key, n]));
    nodes.forEach((n) => { const h = hash(n.key); n.x = ((h & 0xffff) / 0xffff - 0.5) * 400; n.y = ((h >>> 16) / 0xffff - 0.5) * 400; });
    const r = byKey.get(root); if (r) { r.x = 0; r.y = 0; }
    const links = edges.map((e) => [byKey.get(e.src), byKey.get(e.dst)]).filter(([a, b]) => a && b);
    for (let it = 0; it < 220; it++) {
      const cool = 1 - it / 220;
      for (let i = 0; i < nodes.length; i++) for (let j = i + 1; j < nodes.length; j++) {
        const a = nodes[i], b = nodes[j]; let dx = a.x - b.x, dy = a.y - b.y; let d2 = dx * dx + dy * dy + 0.01;
        const f = 1800 / d2; a.x += dx * f * cool; a.y += dy * f * cool; b.x -= dx * f * cool; b.y -= dy * f * cool;
      }
      for (const [a, b] of links) {
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1, f = (d - 90) * 0.04 * cool;
        a.x += dx / d * f; a.y += dy / d * f; b.x -= dx / d * f; b.y -= dy / d * f;
      }
      if (r) { r.x = 0; r.y = 0; }
    }
  }
  function resize() {
    const dpr = window.devicePixelRatio || 1, rect = canvas.getBoundingClientRect();
    canvas.width = rect.width * dpr; canvas.height = rect.height * dpr; ctx.setTransform(dpr, 0, 0, dpr, 0, 0); draw();
  }
  function toScreen(n) { const r = canvas.getBoundingClientRect(); return [r.width / 2 + (n.x + view.x) * view.k, r.height / 2 + (n.y + view.y) * view.k]; }
  function draw() {
    const rect = canvas.getBoundingClientRect(); ctx.clearRect(0, 0, rect.width, rect.height);
    if (!nodes.length) { ctx.fillStyle = "#8b9a9d"; ctx.font = "14px system-ui"; ctx.fillText("Search, then pick a node.", 16, 28); return; }
    const byKey = new Map(nodes.map((n) => [n.key, n]));
    for (const e of edges) {
      const a = byKey.get(e.src), b = byKey.get(e.dst); if (!a || !b) continue;
      const [x1, y1] = toScreen(a), [x2, y2] = toScreen(b);
      ctx.strokeStyle = e.provenance === "inferred" ? "rgba(247,184,61,0.45)" : "rgba(143,163,167,0.35)";
      ctx.setLineDash(e.provenance === "inferred" ? [4, 4] : []); ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
    }
    ctx.setLineDash([]);
    for (const n of nodes) {
      const [x, y] = toScreen(n), rad = n.key === root ? 9 : n.security ? 7 : 5;
      ctx.fillStyle = KIND_COLOR[n.kind] || "#8b9a9d"; ctx.beginPath(); ctx.arc(x, y, rad, 0, Math.PI * 2); ctx.fill();
      if (n.key === root) { ctx.strokeStyle = "#e6ecec"; ctx.lineWidth = 2; ctx.stroke(); ctx.lineWidth = 1; }
      if (view.k > 0.7 || n.key === root || n.security) {
        ctx.fillStyle = "#e6ecec"; ctx.font = "11px ui-monospace, monospace";
        ctx.fillText((n.name || n.key).slice(0, 32), x + rad + 3, y + 4);
      }
    }
  }
  function pick(px, py) {
    let best = null, bd = 18 * 18;
    for (const n of nodes) { const [x, y] = toScreen(n); const d = (x - px) ** 2 + (y - py) ** 2; if (d < bd) { bd = d; best = n; } }
    return best;
  }
  canvas.addEventListener("pointerdown", (ev) => { canvas.setPointerCapture(ev.pointerId); drag = { x: ev.clientX, y: ev.clientY, vx: view.x, vy: view.y, moved: false }; });
  canvas.addEventListener("pointermove", (ev) => {
    if (!drag) return; const dx = ev.clientX - drag.x, dy = ev.clientY - drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 4) drag.moved = true;
    view.x = drag.vx + dx / view.k; view.y = drag.vy + dy / view.k; draw();
  });
  canvas.addEventListener("pointerup", (ev) => {
    const wasDrag = drag && drag.moved; drag = null; if (wasDrag) return;
    const r = canvas.getBoundingClientRect(); const n = pick(ev.clientX - r.left, ev.clientY - r.top);
    if (n) openNode(n.key);
  });
  canvas.addEventListener("wheel", (ev) => { ev.preventDefault(); view.k = Math.min(4, Math.max(0.2, view.k * (ev.deltaY < 0 ? 1.15 : 0.87))); draw(); }, { passive: false });
  window.addEventListener("resize", () => active === "explore" && resize());
  return {
    load(h) { nodes = h.nodes.map((n) => ({ ...n })); edges = h.edges; root = h.root; view = { x: 0, y: 0, k: nodes.length > 60 ? 0.6 : 1 }; layout(); resize(); },
    resize,
  };
})();

// ---------- impact ----------
async function loadRepos() {
  if (!Object.keys(repos).length) { try { repos = (await api("repos")).repos; } catch (e) { toast(e.message); } }
  const sel = document.getElementById("impact-repo");
  if (!sel.options.length) sel.append(...Object.keys(repos).map((r) => el("option", { value: r }, r)));
}
document.getElementById("impact-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const out = document.getElementById("impact-out");
  out.replaceChildren(el("p", { class: "muted" }, "Walking the graph…"));
  try {
    const d = await api("impact", {
      repo: document.getElementById("impact-repo").value,
      files: document.getElementById("impact-files").value.split("\n").map((s) => s.trim()).filter(Boolean).join(","),
      depth: document.getElementById("impact-depth").value,
    });
    const row = (n) => el("tr", { class: n.security ? "sec" : "", onclick: () => openNode(n.key) },
      el("td", { class: "kind" }, n.kind), el("td", {}, n.name || n.key), el("td", {}, n.depth ?? ""),
      el("td", { class: "mono muted" }, (n.via || n.path || []).slice?.(-3).join(" → ") || ""));
    out.replaceChildren(
      el("div", { class: "cards" }, card(d.changed_nodes.length, "changed nodes"), card(d.affected.length, "affected"),
        card(d.highlighted.length, "security", true), card(d.tests.length, "tests")),
      d.unknowns.length ? el("div", {}, el("h2", {}, "Unknowns"), ...d.unknowns.map((u) => el("p", { class: "inferred" }, u))) : null,
      el("h2", {}, "Security nodes in the path"),
      el("table", { class: "grid" }, el("tbody", {}, ...d.highlighted.map(row))),
      el("h2", {}, "All affected"),
      el("table", { class: "grid" }, el("tbody", {}, ...d.affected.map(row))),
      el("h2", {}, "Tests to run"),
      el("ul", { class: "list" }, ...d.tests.map((t) => el("li", { onclick: () => openNode(t.key) }, el("span", { class: "kind" }, "test"), t.name || t.key))),
    );
  } catch (e) { out.replaceChildren(); toast("Impact: " + e.message); }
});

// ---------- network ----------
async function loadNetwork() {
  try {
    const d = await api("map");
    const run = d.live.run;
    const tally = {};
    d.live.hosts.forEach((h) => { tally[h.status] = (tally[h.status] || 0) + 1; });
    const ports = d.live.hosts.flatMap((h) => h.ports);
    const openPorts = ports.filter((p) => p.state === "open").length;
    document.getElementById("net-run").textContent = run
      ? `Run #${run.id} at ${run.finished}: ${tally.up || 0} up, ${tally["no-answer"] || 0} no answer` +
        (tally.denied ? `, ${tally.denied} denied` : "") +
        ` of ${d.live.hosts.length} host(s); ${openPorts}/${ports.length} ports open. TCP connect only; refused = host up.`
      : "No observe run yet. Configure [observe] and run: phrour-repograph observe";
    const hosts = document.getElementById("hosts");
    const order = { "no-answer": 0, denied: 1, unknown: 2, up: 3 };
    const sorted = [...d.live.hosts].sort((a, b) => (order[a.status] ?? 2) - (order[b.status] ?? 2));
    hosts.replaceChildren(...sorted.map((h) => el("div", { class: "host" },
      el("div", { class: "h" }, el("span", { class: "dot " + h.status, title: h.status }), h.name || h.target),
      el("div", { class: "mono muted" }, h.address + (h.node ? " · " + h.node : "")),
      el("div", { class: "ports" }, ...h.ports.map((p) => el("span", { class: "port " + p.state, title: p.detail || p.state },
        p.port + (p.latency_ms != null ? ` ${Math.round(p.latency_ms)}ms` : "")))),
      h.node ? el("button", { onclick: () => openNode(h.node) }, "Open in graph") : null)));
    document.querySelector("#assets tbody").replaceChildren(...d.assets.map((a) => el("tr", { onclick: () => openNode(a.key) },
      el("td", { class: "kind" }, a.kind), el("td", {}, a.name), el("td", { class: "mono" }, a.ports.join(" ")), el("td", { class: "mono muted" }, a.repo || ""))));
  } catch (e) { toast("Network: " + e.message); }
}

// ---------- advisories ----------
async function loadAdvisories() {
  try {
    const d = await api("advisories");
    const box = document.getElementById("adv");
    box.replaceChildren(...d.advisories.map((a) => el("div", { class: "adv" },
      el("div", {}, el("strong", {}, a.node.name), " ", a.attrs.level ? el("span", { class: "pill" }, a.attrs.level) : null),
      a.attrs.summary ? el("p", {}, a.attrs.summary) : null,
      el("div", { class: "ports" }, ...a.affects.map((n) => el("button", { onclick: () => openNode(n.key) }, n.kind + ": " + (n.name || n.key)))),
      el("button", { onclick: () => openNode(a.node.key) }, "Open in graph"))));
    if (!d.advisories.length) box.append(el("p", { class: "muted" }, "No advisories imported yet."));
  } catch (e) { toast("Advisories: " + e.message); }
}

// Live refresh: the visible pane reloads every 20 s.
setInterval(() => { if (document.visibilityState === "visible") ({ overview: loadOverview, network: loadNetwork, advisories: loadAdvisories })[active]?.(); }, 20000);
show((location.hash || "#overview").slice(1));
loadOverview();
