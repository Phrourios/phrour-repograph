// PhrourRepograph UI. No framework, no network beyond this origin.
// Every value from the store is untrusted text: it reaches the page through textContent,
// SVG attributes and canvas fillText only, never through innerHTML.
"use strict";

const { GraphView, hash } = window.RG;

// ---------- vocabulary ----------
const KIND = {
  repository: { color: "#4fd6cf", shape: "hexagon", label: "Repository" },
  module: { color: "#9fb4b8", shape: "circle", label: "Module" },
  dependency: { color: "#f7b83d", shape: "diamond", label: "Dependency" },
  endpoint: { color: "#ff9f6b", shape: "triangle", label: "Endpoint" },
  rule: { color: "#f27fc0", shape: "square", label: "Rule" },
  technique: { color: "#ff6b9a", shape: "square", label: "Technique" },
  vulnerability: { color: "#ff6b6b", shape: "octagon", label: "Vulnerability" },
  image: { color: "#b48cff", shape: "square", label: "Image" },
  host: { color: "#b48cff", shape: "circle", label: "Host" },
  service: { color: "#b48cff", shape: "hexagon", label: "Service" },
  container: { color: "#b48cff", shape: "square", label: "Container" },
  port: { color: "#8f7fd6", shape: "circle", label: "Port" },
  identity: { color: "#4fd6cf", shape: "diamond", label: "Identity" },
  control: { color: "#4fd6cf", shape: "square", label: "Control" },
  function: { color: "#d4dcde", shape: "circle", label: "Function" },
  class: { color: "#6ea8ff", shape: "circle", label: "Class" },
  test: { color: "#5fd38d", shape: "circle", label: "Test" },
  file: { color: "#5d6d70", shape: "square", label: "File" },
  doc: { color: "#6a7c80", shape: "square", label: "Doc" },
};
const kindOf = (k) => KIND[k] || { color: "#8b9a9d", shape: "circle", label: k || "node" };
const EDGE = {
  member: { color: "#3a5157", label: "member of" },
  imports: { color: "#6ea8ff", label: "imports" },
  calls: { color: "#4fd6cf", label: "calls" },
  references: { color: "#8b9a9d", label: "references" },
  tests: { color: "#5fd38d", label: "tests" },
  documents: { color: "#6a7c80", label: "documents" },
  defines: { color: "#b48cff", label: "defines" },
  handles: { color: "#ff9f6b", label: "handles" },
  detects: { color: "#f27fc0", label: "detects" },
  affects: { color: "#ff6b6b", label: "affects" },
  exposes: { color: "#b48cff", label: "exposes" },
  contains: { color: "#3a5157", label: "contains" },
  route: { color: "#3f5a61", label: "route" },
  port: { color: "#3f5a61", label: "port" },
};
const edgeOf = (k) => EDGE[k] || { color: "#7d8f93", label: k };
const DEFAULT_EDGES = new Set(["member", "imports", "calls", "handles", "detects", "defines", "affects", "exposes"]);
const SEC = new Set(["rule", "control", "identity", "vulnerability", "service", "endpoint", "technique"]);
const EVIDENCE_RANK = { "endpoint-call": 0, "entrypoint-call": 1, "endpoint-reference": 2, "entrypoint-reference": 3, "endpoint-import": 3.5, "entrypoint-import": 3.6, called: 4, imported: 5, "test-only": 6, "not-imported": 7 };

// ---------- helpers ----------
function el(tag, attrs, ...kids) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "bg") node.style.background = v;
    else if (k === "fg") node.style.color = v;
    // CSS custom properties through the CSSOM: the CSP refuses style attributes.
    else if (k === "css") for (const [p, val] of Object.entries(v)) node.style.setProperty(p, val);
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat(3)) {
    if (kid === null || kid === undefined || kid === false) continue;
    node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return node;
}
function svg(tag, attrs, ...kids) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
  for (const kid of kids.flat()) if (kid) node.append(kid);
  return node;
}
const $ = (id) => document.getElementById(id);
// replaceChildren() neither flattens arrays nor drops null; this does both.
function fill(node, ...kids) {
  node.replaceChildren(...kids.flat(4).filter((k) => k !== null && k !== undefined && k !== false)
    .map((k) => (k instanceof Node ? k : document.createTextNode(String(k)))));
  return node;
}
// Enter or Space on a role="button" row runs the same action as a click.
function keyActivate(ev) { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); ev.currentTarget.click(); } }
const fmt = (n) => (n == null ? "–" : Number(n).toLocaleString("en-US"));
const shortRepo = (r) => (r || "").split("/").slice(-1)[0] || r || "(none)";
const clock = () => new Date().toLocaleTimeString("en-GB", { hour12: false });
function ago(iso) {
  if (!iso) return "never";
  const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
  if (s < 60) return Math.round(s) + "s ago";
  if (s < 3600) return Math.round(s / 60) + "m ago";
  if (s < 172800) return Math.round(s / 3600) + "h ago";
  return Math.round(s / 86400) + "d ago";
}
function toast(msg, info) {
  const t = $("toast");
  t.textContent = msg; t.className = "toast" + (info ? " info" : ""); t.hidden = false;
  clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.hidden = true; }, info ? 2500 : 6000);
}
window.onerror = (msg) => { toast("Page error: " + msg); };
window.addEventListener("unhandledrejection", (ev) => toast("Error: " + (ev.reason && ev.reason.message || ev.reason)));
async function api(route, params) {
  const pairs = [];
  for (const [k, v] of Object.entries(params || {})) {
    if (v === "" || v == null) continue;
    for (const item of Array.isArray(v) ? v : [v]) pairs.push([k, item]);
  }
  const qs = new URLSearchParams(pairs).toString();
  const res = await fetch("/api/" + route + (qs ? "?" + qs : ""), { headers: { Accept: "application/json" } });
  const data = await res.json().catch(() => ({ error: "bad response" }));
  if (!res.ok) throw new Error(data.error || res.statusText);
  // The service worker answered from its saved copy: say so once, so nobody mistakes it for live data.
  if (res.headers.get("X-RG-Offline") && !api.warned) { api.warned = true; toast("Offline: showing the last saved copy."); }
  else if (!res.headers.get("X-RG-Offline")) api.warned = false;
  return data;
}
const store = {
  get(k, d) { try { const v = localStorage.getItem("rg." + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem("rg." + k, JSON.stringify(v)); } catch { /* private mode */ } },
};
function nameFromKey(key) {
  const tail = key.split("#").pop();
  const parts = tail.split(":");
  return parts[parts.length - 1].split("/").pop();
}
function kindFromKey(key) {
  const p = key.split(":")[0];
  return { symbol: "function", repo: "repository" }[p] || p;
}
function legendItem(kind) {
  const m = kindOf(kind);
  const s = svg("svg", { viewBox: "0 0 12 12" });
  const shapes = {
    circle: () => svg("circle", { cx: 6, cy: 6, r: 5, fill: m.color }),
    diamond: () => svg("path", { d: "M6 0.5 11.5 6 6 11.5 0.5 6Z", fill: m.color }),
    square: () => svg("rect", { x: 1, y: 1, width: 10, height: 10, rx: 1.5, fill: m.color }),
    triangle: () => svg("path", { d: "M6 0.5 11.5 11 0.5 11Z", fill: m.color }),
    hexagon: () => svg("path", { d: "M6 0.5 11 3.3 11 8.7 6 11.5 1 8.7 1 3.3Z", fill: "none", stroke: m.color, "stroke-width": 1.8 }),
    octagon: () => svg("path", { d: "M3.7 0.5h4.6L11.5 3.7v4.6L8.3 11.5H3.7L0.5 8.3V3.7Z", fill: m.color }),
  };
  s.append((shapes[m.shape] || shapes.circle)());
  return el("span", {}, s, m.label);
}

// ---------- shell ----------
const state = {
  view: "atlas", scope: store.get("scope", ""), stats: null, atlas: null, atlasAll: null,
  pulse: null, mapData: null, colorBy: store.get("colorBy", "kind"),
  edgesOn: new Set(store.get("edgesOn", [...DEFAULT_EDGES])), inferred: store.get("inferred", true),
  expanded: new Map(), feed: [], baseline: null,
};
const loaders = {};
// Rail order; the number keys follow it.
const VIEW_ORDER = ["brief", "changes", "atlas", "review", "paths", "impact", "network", "overview"];
// The hash is "#view" or "#view/<node key>": a link that opens one node can be shared.
function parseHash() {
  const raw = (location.hash || "").slice(1), cut = raw.indexOf("/");
  if (cut < 0) return { view: raw, key: null };
  let key = null;
  try { key = decodeURIComponent(raw.slice(cut + 1)) || null; } catch { key = null; }
  return { view: raw.slice(0, cut), key };
}
function setHash(view, key) {
  const want = "#" + view + (key ? "/" + encodeURIComponent(key) : "");
  if (location.hash !== want) history.replaceState(null, "", want);
}
function show(view) {
  if (!document.getElementById(view)) view = "atlas";
  if (state.view !== view && !inspector.hidden) closeInspector();
  if (state.view === "changes" && view !== "changes") markSeen();
  state.view = view;
  document.querySelectorAll(".rail button").forEach((b) => {
    b.classList.toggle("on", b.dataset.view === view);
    if (b.dataset.view === view) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
  });
  document.querySelectorAll(".view").forEach((p) => p.classList.toggle("on", p.id === view));
  if (parseHash().view !== view) setHash(view);
  loaders[view] && loaders[view]();
  for (const g of Object.values(views)) g && g.resize();
}
const views = {};
document.querySelectorAll(".rail button").forEach((b) => b.addEventListener("click", () => show(b.dataset.view)));
window.addEventListener("hashchange", () => openHash());
function openHash() {
  const { view, key } = parseHash();
  // The skip link targets #main: keep the current view and move focus there.
  if (view === "main") { const m = $("main"); m && m.focus(); return; }
  show(view || "atlas");
  if (key) state.view === "atlas" ? revealInAtlas(key) : openInspector(key, state.view);
}
window.addEventListener("resize", () => { for (const g of Object.values(views)) g && g.resize(); });

// ---------- atlas ----------
const tip = $("tip");
document.querySelector("main").append(tip);
function showTip(d, x, y, host) {
  if (!d) { tip.hidden = true; return; }
  const m = kindOf(d.kind);
  const bits = [];
  if (d.functions || d.classes || d.tests) bits.push(`${fmt(d.functions)} fn · ${fmt(d.classes)} class · ${fmt(d.tests)} test`);
  if (d.degree) bits.push(`${fmt(d.degree)} links`);
  if (d.tipExtra) bits.push(d.tipExtra);
  fill(tip, 
    el("div", { class: "k", fg: m.color }, m.label + (d.security ? " · security" : "")),
    el("div", {}, el("b", {}, d.name || d.key)),
    d.path ? el("div", { class: "p" }, d.path + (d.line ? ":" + d.line : "")) : (d.repo ? el("div", { class: "p" }, d.repo) : null),
    bits.length ? el("div", { class: "m" }, bits.join(" · ")) : null,
  );
  const box = (host || $("atlas")).getBoundingClientRect();
  const main = document.querySelector("main").getBoundingClientRect();
  tip.hidden = false;
  const left = box.left - main.left + x + 16, top = box.top - main.top + y + 14;
  tip.style.left = Math.min(left, main.width - tip.offsetWidth - 10) + "px";
  tip.style.top = Math.min(top, main.height - tip.offsetHeight - 10) + "px";
}
function repoColor(repo) { return `hsl(${hash(repo || "") % 360}, 52%, 64%)`; }
function atlasNodeColor(d) {
  if (d.kind === "module" && state.colorBy === "repo") return repoColor(d.repo);
  if (d.kind === "repository" && state.colorBy === "repo") return repoColor(d.repo);
  return kindOf(d.kind).color;
}
function atlasRadius(d) {
  switch (d.kind) {
    case "repository": return 12 + Math.min(10, Math.sqrt(d.degree || 1));
    case "module": return 3 + Math.min(9, Math.sqrt((d.functions || 0) + (d.classes || 0) + (d.tests || 0)) * 0.85);
    case "dependency": return 4.5 + Math.min(8, Math.sqrt(d.degree || 1) * 1.1);
    case "vulnerability": return 9;
    default: return SEC.has(d.kind) ? 7 : 3.5;
  }
}
const repoSeed = new Map();
views.atlas = new GraphView($("atlas-canvas"), {
  nodeColor: atlasNodeColor,
  radius: atlasRadius,
  shape: (d) => kindOf(d.kind).shape,
  label: (d) => (d.kind === "repository" ? shortRepo(d.repo || d.name) : d.kind === "module" ? d.name.split(".").slice(-2).join(".") : d.name),
  alwaysLabel: (d) => d.kind === "repository" || d.kind === "vulnerability" || d.kind === "endpoint",
  edgeColor: (e) => edgeOf(e.kind).color,
  linkDistance: (e, s, t) => ({ member: 64, imports: 70, calls: 60, dependency: 90 })[e.kind] || (t.kind === "dependency" ? 110 : 80),
  linkStrength: (e) => ({ member: 0.9, imports: 0.35, calls: 0.35, references: 0.12, tests: 0.15, documents: 0.08 })[e.kind] || 0.4,
  charge: -150, gravity: 0.012,
  seed: (d) => {
    if (d.kind === "repository") return repoSeed.get(d.key);
    const home = repoSeed.get("repo:" + d.repo);
    if (home) { const a = (hash(d.key) % 6283) / 1000, r = 30 + (hash("r" + d.key) % 70); return { x: home.x + Math.cos(a) * r, y: home.y + Math.sin(a) * r }; }
    return null;
  },
  onSelect: (d) => openInspector(d.key, "atlas"),
  onDouble: (d) => toggleExpand(d.key),
  onHover: (d, x, y) => showTip(d, x, y, $("atlas")),
  onBackground: () => closeInspector(),
  empty: "No nodes in this scope.",
});
function seedRepos(nodes) {
  const repos = nodes.filter((n) => n.kind === "repository").sort((a, b) => (b.degree - a.degree) || (a.key < b.key ? -1 : 1));
  repos.forEach((n, i) => { const a = i * 2.39996, r = 140 * Math.sqrt(i + 0.6); repoSeed.set(n.key, { x: Math.cos(a) * r, y: Math.sin(a) * r }); });
}
function atlasEdgeFilter(e) {
  if (!state.inferred && e.provenance === "inferred") return false;
  return state.edgesOn.has(e.kind) || e.kind === "expanded" || e.expanded;
}
views.atlas.setEdgeFilter(atlasEdgeFilter);
function composeAtlas() {
  const nodes = [...state.atlas.nodes];
  const edges = [...state.atlas.edges];
  const have = new Set(nodes.map((n) => n.key));
  for (const sub of state.expanded.values()) {
    for (const n of sub.nodes) if (!have.has(n.key)) { have.add(n.key); nodes.push(n); }
    for (const e of sub.edges) edges.push(e);
  }
  return { nodes, edges };
}
async function loadAtlas(live) {
  $("atlas-loading").hidden = !!state.atlas;
  try {
    const data = await api("atlas", { repo: state.scope });
    const first = !state.atlas;
    state.atlas = data;
    if (!state.scope) state.atlasAll = data;
    if (first || !live) seedRepos(data.nodes);
    const diff = views.atlas.setData(composeAtlas(), { quiet: first || !live });
    renderEdgeChips();
    renderAtlasStat();
    markWatched(); loadRecent();
    if (first || !live) setTimeout(() => views.atlas.fit(null, false), 30), setTimeout(() => views.atlas.fit(), 1600);
    return diff;
  } catch (e) { toast("Atlas: " + e.message); return null; }
  finally { $("atlas-loading").hidden = true; }
}
function renderAtlasStat() {
  const a = state.atlas; if (!a) return;
  const shown = a.edges.filter(atlasEdgeFilter).length;
  $("atlas-stat").textContent = `${fmt(a.nodes.length)} nodes · ${fmt(shown)}/${fmt(a.edges.length)} edges · ${fmt(a.folded)} folded in`;
}
function renderEdgeChips() {
  const kinds = state.atlas ? state.atlas.edge_kinds : {};
  fill($("edge-chips"), ...Object.entries(kinds).sort((a, b) => b[1] - a[1]).map(([k, n]) => {
    const on = state.edgesOn.has(k);
    return el("button", {
      type: "button", class: "chip", "aria-pressed": String(on), title: `${edgeOf(k).label}: ${fmt(n)} edges`,
      onclick: () => {
        state.edgesOn.has(k) ? state.edgesOn.delete(k) : state.edgesOn.add(k);
        store.set("edgesOn", [...state.edgesOn]);
        views.atlas.setEdgeFilter(atlasEdgeFilter); views.atlas.reheat(0.25);
        renderEdgeChips(); renderAtlasStat();
      },
    }, el("span", { class: "sw", bg: edgeOf(k).color }), edgeOf(k).label, el("span", { class: "ct" }, fmt(n)));
  }));
  const present = new Set((state.atlas ? state.atlas.nodes : []).map((n) => n.kind));
  for (const sub of state.expanded.values()) for (const n of sub.nodes) present.add(n.kind);
  fill($("legend"), ...Object.keys(KIND).filter((k) => present.has(k)).map(legendItem),
    el("span", { class: "muted" }, "dashed = inferred · ring = security"));
  atlasInsets();
}
// Fit the graph between the toolbar and the legend, so no node starts under a panel.
function atlasInsets() {
  const tl = document.querySelector("#atlas .hud.tl"), lg = $("legend");
  if (!tl || !lg || !views.atlas) return;
  views.atlas.o.topInset = tl.offsetTop + tl.offsetHeight + 8;
  views.atlas.o.bottomInset = lg.offsetHeight ? lg.offsetHeight + 14 : 0;
}
window.addEventListener("resize", atlasInsets);
function pressed(id, on) { $(id).setAttribute("aria-pressed", String(on)); }
$("t-inferred").addEventListener("click", () => {
  state.inferred = !state.inferred; store.set("inferred", state.inferred); pressed("t-inferred", state.inferred);
  views.atlas.setEdgeFilter(atlasEdgeFilter); renderAtlasStat();
});
$("t-color").addEventListener("click", () => {
  state.colorBy = state.colorBy === "kind" ? "repo" : "kind"; store.set("colorBy", state.colorBy);
  $("t-color").textContent = "Colour: " + state.colorBy; views.atlas.request();
});
$("t-labels").addEventListener("click", () => { views.atlas.labelsOn = !views.atlas.labelsOn; pressed("t-labels", views.atlas.labelsOn); views.atlas.request(); });
$("t-freeze").addEventListener("click", () => toggleFreeze());
function toggleFreeze() { const g = views.atlas; g.freeze(!g.frozen); pressed("t-freeze", g.frozen); }
$("z-in").addEventListener("click", () => views.atlas.zoomBy(1.4));
$("z-out").addEventListener("click", () => views.atlas.zoomBy(1 / 1.4));
$("z-fit").addEventListener("click", () => views.atlas.fit());
$("z-unpin").addEventListener("click", () => views.atlas.unpinAll());
pressed("t-inferred", state.inferred);
$("t-color").textContent = "Colour: " + state.colorBy;

async function toggleExpand(key) {
  if (state.expanded.has(key)) {
    state.expanded.delete(key);
    views.atlas.setData(composeAtlas());
    renderEdgeChips();
    return;
  }
  try {
    const hood = await api("neighborhood", { key, depth: 1, limit: 160 });
    const nodes = hood.nodes.map((n) => ({ ...n, expandedFrom: key }));
    const edges = hood.edges.map((e) => ({ ...e, expanded: true }));
    state.expanded.set(key, { nodes, edges });
    const diff = views.atlas.merge({ nodes, edges }, key);
    renderEdgeChips();
    toast(`Expanded ${nameFromKey(key)}: ${diff.added.length} node(s)${hood.truncated ? " (capped at 160)" : ""}. Double-click again to fold.`, true);
  } catch (e) { toast("Expand: " + e.message); }
}
async function revealInAtlas(key) {
  if (state.view !== "atlas") show("atlas");
  if (!state.atlas) await loadAtlas();
  if (!views.atlas.nodes.has(key)) {
    try {
      const hood = await api("neighborhood", { key, depth: 1, limit: 80 });
      const nodes = hood.nodes.map((n) => ({ ...n, expandedFrom: key }));
      state.expanded.set(key, { nodes, edges: hood.edges.map((e) => ({ ...e, expanded: true })) });
      const anchor = hood.nodes.map((n) => n.key).find((k) => views.atlas.nodes.has(k));
      views.atlas.merge(state.expanded.get(key), anchor);
      renderEdgeChips();
    } catch (e) { toast("Reveal: " + e.message); return; }
  }
  setTimeout(() => { views.atlas.select(key, { fly: true }); }, 60);
  openInspector(key, "atlas");
}
loaders.atlas = () => { if (!state.atlas) loadAtlas(); };

// scope
async function loadScopes() {
  try {
    const s = await api("stats");
    state.stats = s;
    const sel = $("scope");
    const repos = Object.entries(s.repos || {}).sort((a, b) => b[1].nodes - a[1].nodes);
    fill(sel, el("option", { value: "" }, `All repositories (${repos.length})`),
      ...repos.map(([r, v]) => el("option", { value: r }, `${shortRepo(r)} · ${fmt(v.nodes)}`)));
    sel.value = state.scope;
    if (sel.value !== state.scope) { state.scope = ""; store.set("scope", ""); }
  } catch (e) { toast("Stats: " + e.message); }
}
$("scope").addEventListener("change", async (ev) => {
  state.scope = ev.target.value; store.set("scope", state.scope);
  state.expanded.clear(); views.atlas.clear(); state.atlas = null;
  closeInspector();
  if (state.view !== "atlas") show("atlas"); else loadAtlas();
});

// ---------- inspector ----------
const inspector = $("inspector");
$("insp-close").addEventListener("click", () => closeInspector());
function setCover() {
  const open = !inspector.hidden;
  const r = inspector.getBoundingClientRect(), phone = window.innerWidth <= 680;
  for (const g of Object.values(views)) {
    if (!g) continue;
    g.cover = open ? (phone ? { right: 0, bottom: r.height } : { right: r.width + 12, bottom: 0 }) : { right: 0, bottom: 0 };
  }
}
new MutationObserver(setCover).observe(inspector, { attributes: true, attributeFilter: ["hidden"] });
function closeInspector() { inspector.hidden = true; views.atlas.select(null); views.atlas.focusOn(null); setHash(state.view); }
async function openInspector(key, from) {
  inspector.hidden = false;
  setHash(state.view, key);
  setCover();
  const body = $("insp-body");
  fill(body, el("div", { class: "loading" }, el("span", { class: "spinner" })));
  try {
    const d = await api("node", { key });
    renderInspector(d, from);
  } catch (e) { fill(body, el("p", { class: "empty" }, e.message)); }
}
function renderInspector(d, from) {
  const n = d.node, m = kindOf(n.kind);
  const atlasNode = state.atlas && state.atlas.nodes.find((x) => x.key === n.key);
  const attrs = n.attrs && typeof n.attrs === "object" ? n.attrs : {};
  const groups = (list) => {
    const by = new Map();
    for (const e of list) { if (!by.has(e.kind)) by.set(e.kind, []); by.get(e.kind).push(e); }
    return [...by.entries()].sort((a, b) => b[1].length - a[1].length);
  };
  const edgeBlock = (dir, list) => groups(list).map(([kind, items]) => el("details", { class: "eg", open: items.length <= 6 ? true : null },
    el("summary", {}, el("b", { fg: edgeOf(kind).color }, (dir === "out" ? "→ " : "← ") + edgeOf(kind).label), el("span", {}, fmt(items.length))),
    ...items.slice(0, 120).map((e) => el("div", { class: "erow", onclick: () => navigateTo(e.node.key) },
      el("i", { bg: kindOf(e.node.kind).color }),
      el("span", { class: "nm", title: e.node.key }, e.node.name || e.node.key),
      e.provenance === "inferred" ? el("span", { class: "pv" }, "inferred " + (e.confidence != null ? Number(e.confidence).toFixed(2) : "")) : null)),
    items.length > 120 ? el("div", { class: "muted small" }, `${items.length - 120} more not shown`) : null));
  const actions = [];
  if (state.view === "atlas" || from !== "atlas") actions.push(el("button", { onclick: () => revealInAtlas(n.key) }, "Show in atlas"));
  if (state.view === "atlas") actions.push(el("button", { onclick: () => toggleExpand(n.key) }, state.expanded.has(n.key) ? "Fold" : "Expand"));
  if (n.path && n.repo) actions.push(el("button", { onclick: () => runImpactFor(n.repo, n.path) }, "Blast radius"));
  if (n.kind === "dependency") actions.push(el("button", { class: "hot", onclick: () => openPaths(null, n.key) }, "Attack paths"));
  const wkey = n.kind === "repository" ? "repo:" + n.repo : n.key;
  const star = el("button", { class: "star" + (watch.has(wkey) ? " on" : ""), "aria-pressed": String(watch.has(wkey)), title: "Watch: follow its changes in the Changes view" }, watch.has(wkey) ? "★ Watching" : "☆ Watch");
  star.addEventListener("click", () => { const on = watch.toggle({ key: wkey, name: n.name || n.key, kind: n.kind }); star.classList.toggle("on", on); star.setAttribute("aria-pressed", String(on)); star.textContent = on ? "★ Watching" : "☆ Watch"; });
  actions.push(star);
  const copy = el("button", { onclick: async () => { try { await navigator.clipboard.writeText(n.key); copy.textContent = "copied"; } catch { copy.textContent = "no clipboard"; } } }, "copy");
  const mini = atlasNode && (atlasNode.functions || atlasNode.classes || atlasNode.tests)
    ? [["functions", atlasNode.functions], ["classes", atlasNode.classes], ["tests", atlasNode.tests]]
    : [["out", d.out.length], ["in", d.in.length], ["links", d.out.length + d.in.length]];
  fill($("insp-body"), 
    el("div", { class: "insp-kind", fg: m.color }, el("i", { bg: m.color }), m.label, n.security ? " · security" : ""),
    el("div", { class: "insp-name" }, n.name || n.key),
    el("div", { class: "insp-key" }, el("span", {}, n.key), copy),
    n.path ? el("div", { class: "insp-path" }, n.path + (n.line ? ":" + n.line : "")) : null,
    n.repo ? el("div", { class: "insp-path muted" }, n.repo) : null,
    el("div", { class: "mini" }, ...mini.map(([l, v]) => el("div", {}, el("b", {}, fmt(v)), el("span", {}, l)))),
    el("div", { class: "actions" }, ...actions),
    Object.keys(attrs).length ? [el("h2", {}, "Attributes"), el("dl", { class: "attrs" }, ...Object.entries(attrs).sort().flatMap(([k, v]) => [
      el("dt", {}, k), el("dd", {}, (typeof v === "string" ? v : JSON.stringify(v)).slice(0, 240))]))] : null,
    d.out.length ? el("h2", {}, `Outgoing · ${fmt(d.out.length)}`) : null, edgeBlock("out", d.out),
    d.in.length ? el("h2", {}, `Incoming · ${fmt(d.in.length)}`) : null, edgeBlock("in", d.in),
  );
}
function navigateTo(key) {
  if (state.view === "atlas") revealInAtlas(key);
  else {
    const g = views[state.view];
    if (g && g.nodes.has(key)) { g.select(key, { fly: true }); }
    openInspector(key, state.view);
  }
}

// ---------- search ----------
const q = $("q"), results = $("results"), searchStatus = $("search-status");
function searchOpen(open) { results.hidden = !open; q.setAttribute("aria-expanded", String(open)); }
let searchMode = "text", searchTimer = null, searchSeq = 0, cursor = -1;
$("mode").addEventListener("click", () => {
  searchMode = searchMode === "text" ? "semantic" : "text";
  $("mode").textContent = searchMode; pressed("mode", searchMode === "semantic");
  runSearch();
});
q.addEventListener("input", () => { clearTimeout(searchTimer); searchTimer = setTimeout(runSearch, searchMode === "semantic" ? 400 : 160); });
q.addEventListener("focus", () => { if (results.children.length) searchOpen(true); });
q.addEventListener("keydown", (ev) => {
  const items = [...results.children].filter((li) => li.dataset.key);
  if (ev.key === "ArrowDown" || ev.key === "ArrowUp") {
    ev.preventDefault();
    cursor = Math.max(0, Math.min(items.length - 1, cursor + (ev.key === "ArrowDown" ? 1 : -1)));
    items.forEach((li, i) => li.setAttribute("aria-selected", String(i === cursor)));
    if (items[cursor]) q.setAttribute("aria-activedescendant", items[cursor].id); else q.removeAttribute("aria-activedescendant");
    items[cursor] && items[cursor].scrollIntoView({ block: "nearest" });
  } else if (ev.key === "Enter") {
    ev.preventDefault();
    const pick = items[Math.max(cursor, 0)]; if (pick) choose(pick.dataset.key);
  } else if (ev.key === "Escape") { searchOpen(false); q.blur(); }
});
document.addEventListener("pointerdown", (ev) => { if (!$("search").contains(ev.target)) searchOpen(false); });
async function runSearch() {
  const text = q.value.trim();
  const seq = ++searchSeq;
  if (!text) { searchOpen(false); fill(results); searchStatus.textContent = ""; return; }
  searchOpen(true); cursor = -1;
  fill(results, el("li", { class: "muted" }, searchMode === "semantic" ? "Ranking…" : "Searching…"));
  try {
    const data = await api("search", { q: text, mode: searchMode, limit: 30 });
    if (seq !== searchSeq) return;
    fill(results, ...data.results.map((n, i) => el("li", { "data-key": n.key, role: "option", id: "res-" + i,
      "aria-selected": "false", onclick: () => choose(n.key) },
      el("span", { class: "badge", fg: kindOf(n.kind).color }, n.kind),
      el("span", { class: "nm" }, n.name || n.key),
      n.label === "ranked" ? el("span", { class: "score" }, n.score.toFixed(3)) : el("span", {}),
      el("span", { class: "pt" }, (n.path ? n.path + (n.line ? ":" + n.line : "") : n.key) + (n.repo ? "  ·  " + shortRepo(n.repo) : "")))));
    if (!data.results.length) fill(results, el("li", { class: "muted" }, "No match."));
    searchStatus.textContent = data.results.length ? `${data.results.length} result(s)` : "No match";
  } catch (e) { if (seq === searchSeq) fill(results, el("li", { class: "muted" }, e.message)); }
}
function choose(key) { searchOpen(false); q.removeAttribute("aria-activedescendant"); q.blur(); revealInAtlas(key); }

// ---------- overview ----------
async function loadOverview() {
  try {
    const [s, lens, map] = await Promise.all([api("stats"), api("lens", { limit: 40 }), api("map", { history: 0 }).catch(() => null)]);
    state.stats = s;
    if (!state.baseline) state.baseline = s;
    $("meta").textContent = `v${s.tool_version || "?"} · ontology ${s.ontology} · store ${String(s.store_sha256).slice(0, 12)}`;
    const runs = map && map.live ? map.live.runs : 0;
    fill($("layers"), 
      el("span", { class: "layer on" }, el("i"), "graph.db"),
      el("span", { class: "layer" + (s.layers.vectors ? " on" : "") }, el("i"), "vectors.db"),
      el("span", { class: "layer" + (s.layers.observations ? " on" : "") }, el("i"), `observations.db${runs ? " · " + fmt(runs) + " runs" : ""}`));
    const total = Object.values(s.nodes).reduce((a, b) => a + b, 0);
    const edges = Object.values(s.edges).reduce((a, b) => a + b, 0);
    const base = state.baseline;
    const baseTotal = Object.values(base.nodes).reduce((a, b) => a + b, 0);
    const baseEdges = Object.values(base.edges).reduce((a, b) => a + b, 0);
    const secCount = Object.entries(s.nodes).filter(([k]) => SEC.has(k)).reduce((a, [, v]) => a + v, 0);
    const hosts = map && map.live ? map.live.hosts : [];
    const up = hosts.filter((h) => h.status === "up").length;
    const delta = (now, was) => (now !== was ? el("span", { class: "d" }, (now > was ? "+" : "") + fmt(now - was)) : null);
    const tile = (n, l, accent, extra, go) => el("div", { class: "tile" + (go ? " link" : ""), role: go ? "button" : null, tabindex: go ? "0" : null, onkeydown: go ? keyActivate : null, onclick: go || null },
      el("div", { class: "n" }, typeof n === "number" ? fmt(n) : n), el("div", { class: "l" }, l), extra);
    const tiles = [
      tile(s.files, "files indexed", "#4fd6cf", delta(s.files, base.files)),
      tile(total, "nodes", "#9fb4b8", delta(total, baseTotal), () => show("atlas")),
      tile(edges, "edges", "#6ea8ff", delta(edges, baseEdges), () => show("atlas")),
      tile(Object.keys(s.repos || {}).length, "repositories", "#4fd6cf"),
      tile(secCount, "security nodes", "#ff9f6b"),
      tile(s.nodes.dependency || 0, "dependencies", "#f7b83d", null, () => show("paths")),
      tile(s.nodes.vulnerability || 0, "advisories", "#ff6b6b", null, () => show("paths")),
      tile(hosts.length ? `${up}/${hosts.length}` : "–", "hosts up", "#5fd38d", null, () => show("network")),
    ];
    tiles.forEach((t, i) => t.style.setProperty("--accent", ["#4fd6cf", "#9fb4b8", "#6ea8ff", "#4fd6cf", "#ff9f6b", "#f7b83d", "#ff6b6b", "#5fd38d"][i]));
    fill($("tiles"), ...tiles);
    const kinds = Object.entries(s.nodes).sort((a, b) => b[1] - a[1]);
    fill($("composition"), ...kinds.map(([k, v]) => { const d = el("div", { bg: kindOf(k).color, title: `${k}: ${fmt(v)}` }); d.style.width = (100 * v / total) + "%"; return d; }));
    fill($("composition-legend"), ...kinds.map(([k, v]) => el("span", {}, el("i", { bg: kindOf(k).color }), k, el("b", {}, fmt(v)))));
    const repos = Object.entries(s.repos || {}).sort((a, b) => b[1].nodes - a[1].nodes);
    const max = Math.max(1, ...repos.map(([, v]) => v.nodes));
    fill($("repo-list"), ...repos.map(([r, v]) => {
      const bar = el("div", { class: "bar" }); bar.style.width = (100 * v.nodes / max) + "%";
      const parts = r.split("/");
      return el("div", { class: "repo", title: r, role: "button", tabindex: "0", onkeydown: keyActivate, onclick: () => { $("scope").value = r; $("scope").dispatchEvent(new Event("change")); } },
        bar, el("span", { class: "nm" }, parts.length > 1 ? el("small", {}, parts.slice(0, -1).join("/") + "/") : null, parts.slice(-1)[0]),
        el("span", { class: "v" }, fmt(v.files) + " f"), el("span", { class: "v" }, fmt(v.nodes) + " n"));
    }));
    const groups = Object.entries(lens.groups);
    fill($("lens"), ...(groups.length ? groups.map(([kind, items]) => el("div", { class: "grp" },
      el("b", {}, kind + " ", el("span", {}, fmt(items.length))),
      el("div", { class: "pills" }, ...items.slice(0, 24).map((n) => el("button", { class: "pill", title: n.key, onclick: () => revealInAtlas(n.key) },
        el("i", { bg: kindOf(n.kind).color }), n.name)))))
      : [el("p", { class: "muted" }, "No security nodes in this store yet.")]));
    renderFeed();
  } catch (e) { toast("Overview: " + e.message); }
}
loaders.overview = loadOverview;
function feedPush(kind, text) {
  state.feed.unshift({ t: clock(), kind, text });
  state.feed = state.feed.slice(0, 40);
  renderFeed();
}
function renderFeed() {
  const box = $("feed");
  if (!state.feed.length) return;
  fill(box, ...state.feed.map((f) => el("li", { class: f.kind }, el("time", {}, f.t), el("span", {}, f.text))));
}

// ---------- attack paths ----------
views.paths = new GraphView($("paths-canvas"), {
  nodeColor: (d) => kindOf(d.kind).color,
  radius: (d) => (d.kind === "dependency" ? 11 : d.kind === "endpoint" ? 9 : d.role === "start" ? 8 : 5.5),
  shape: (d) => kindOf(d.kind).shape,
  label: (d) => d.name,
  alwaysLabel: () => true,
  edgeColor: (e, hot) => (hot ? "#f7b83d" : edgeOf(e.kind).color),
  linkDistance: () => 150, linkStrength: () => 0.25, charge: -200,
  target: (d) => ({ x: d.layer * 190, y: d.lane * 70, k: 0.35 }),
  onSelect: (d) => openInspector(d.key, "paths"),
  onHover: (d, x, y) => showTip(d, x, y, $("paths-canvas").parentElement),
  onBackground: () => { inspector.hidden = true; },
  empty: "Pick a package to draw its chains.",
});
const pathsState = { reach: null, repo: null, pkg: null, filter: new Set(), advisories: null };
async function loadPaths() {
  const sel = $("paths-repo");
  if (!sel.options.length) {
    if (!state.stats) await loadScopes();
    let atlasAll = state.atlasAll;
    if (!atlasAll) { try { atlasAll = await api("atlas"); state.atlasAll = atlasAll; } catch { atlasAll = { edges: [], nodes: [] }; } }
    const kinds = new Map(atlasAll.nodes.map((n) => [n.key, n]));
    const depCount = new Map();
    for (const e of atlasAll.edges) {
      const t = kinds.get(e.dst), s = kinds.get(e.src);
      if (t && t.kind === "dependency" && s) depCount.set(s.repo, (depCount.get(s.repo) || 0) + 1);
    }
    const repos = Object.keys(state.stats.repos || {}).sort((a, b) => (depCount.get(b) || 0) - (depCount.get(a) || 0) || (a < b ? -1 : 1));
    fill(sel, ...repos.map((r) => el("option", { value: r }, `${shortRepo(r)}${depCount.get(r) ? " · " + depCount.get(r) + " dep links" : ""}`)));
    sel.value = pathsState.repo || state.scope || repos[0] || "";
  }
  // Another view (the Brief radar, the palette) can ask for one package: pathsState.want.
  const want = pathsState.want;
  if (want) { pathsState.want = null; sel.value = want.repo; await loadReach(want.repo, want.key); return; }
  if (pathsState.repo !== sel.value || !pathsState.reach) await loadReach(sel.value);
}
loaders.paths = loadPaths;
$("paths-repo").addEventListener("change", (ev) => loadReach(ev.target.value));
async function loadReach(repo, focusKey) {
  pathsState.repo = repo;
  fill($("pkg-list"), el("div", { class: "empty" }, el("span", { class: "spinner" }), " Walking chains…"));
  try {
    const [reach, adv] = await Promise.all([api("reach", { repo }), api("advisories")]);
    pathsState.reach = reach; pathsState.advisories = adv.advisories;
    renderPaths(focusKey);
  } catch (e) {
    pathsState.reach = null;
    fill($("pkg-list"), el("div", { class: "empty" }, e.message));
    views.paths.clear();
  }
}
function vulnFor(depKey) {
  return (pathsState.advisories || []).filter((a) => a.affects.some((n) => n.key === depKey));
}
function renderPaths(focusKey) {
  const r = pathsState.reach;
  const pkgs = [...r.packages].sort((a, b) => (vulnFor(b.key).length - vulnFor(a.key).length) ||
    ((EVIDENCE_RANK[a.evidence] ?? 9) - (EVIDENCE_RANK[b.evidence] ?? 9)) || (b.chains_total - a.chains_total) || (a.name < b.name ? -1 : 1));
  const counts = {};
  pkgs.forEach((p) => { counts[p.evidence] = (counts[p.evidence] || 0) + 1; });
  fill($("paths-filter"), ...Object.entries(counts).sort((a, b) => (EVIDENCE_RANK[a[0]] ?? 9) - (EVIDENCE_RANK[b[0]] ?? 9)).map(([ev, n]) => {
    const on = !pathsState.filter.has(ev);
    return el("button", { class: "chip", "aria-pressed": String(on), onclick: () => { on ? pathsState.filter.add(ev) : pathsState.filter.delete(ev); renderPaths(); } },
      el("span", { class: "badge " + ev }, ev), el("span", { class: "ct" }, n));
  }));
  const advs = (pathsState.advisories || []).filter((a) => a.affects.some((n) => pkgs.some((p) => p.key === n.key)));
  fill($("advisories"), ...(advs.length ? [el("div", { class: "adv-box" }, el("h2", {}, `Advisories · ${advs.length}`),
    ...advs.map((a) => {
      const facts = a.facts || {};
      const affected = (a.affects || []).filter((n) => pkgs.some((p) => p.key === n.key));
      const source = affected.map((n) => facts[n.key]).find((f) => f && f.source === "exploitgraph");
      return el("div", { class: "adv" }, el("strong", {}, a.node.name), " ",
        a.attrs.summary ? el("div", { class: "muted" }, a.attrs.summary) : null,
        ...affected.map((n) => {
          const fact = facts[n.key] || {};
          return el("div", { class: "adv-fact" },
            el("span", { class: "mono" }, n.name),
            fact.installed_version ? el("span", { class: "mono muted" }, fact.installed_version) : null,
            fact.classification ? el("span", { class: "badge " + fact.classification }, fact.classification) : null,
            fact.code_evidence ? el("span", { class: "badge " + fact.code_evidence }, fact.code_evidence) : null);
        }),
        source ? el("div", { class: "muted small" }, `ExploitGraph${source.record_id ? " · " + source.record_id : ""}${source.source_file ? " · " + source.source_file : ""}`) : null);
    }))] : []));
  const visible = pkgs.filter((p) => !pathsState.filter.has(p.evidence));
  fill($("pkg-list"), ...visible.map((p) => {
    const v = vulnFor(p.key);
    const li = el("div", { class: "pkg" + (v.length ? " vuln" : "") + (pathsState.pkg === p.key ? " on" : ""), role: "button", tabindex: "0", onkeydown: keyActivate, "data-key": p.key, onclick: () => drawPackage(p.key) },
      el("span", { class: "nm" }, p.name),
      el("span", { class: "pkg-ev" }, v.length ? el("span", { class: "badge vuln" }, `${v.length} advisory`) : null, " ", el("span", { class: "badge " + p.evidence }, p.evidence)),
      el("span", { class: "sub" }, `${fmt(p.chains_total)} chain(s) · ${fmt(p.importers.length)} importer(s) · ${fmt((p.uses || []).length)} use(s) · mapping ${p.mapping.provenance}${p.mapping.provenance === "inferred" ? " " + p.mapping.confidence : ""}`));
    return li;
  }));
  if (!visible.length) fill($("pkg-list"), el("div", { class: "empty" }, r.packages.length ? "Every package is filtered out." : "No third-party Python imports in this repository."));
  const target = focusKey || pathsState.pkg || (visible.find((p) => p.chains_total) || visible[0] || {}).key;
  if (target) drawPackage(target);
}
function drawPackage(key) {
  const p = pathsState.reach.packages.find((x) => x.key === key);
  if (!p) return;
  pathsState.pkg = key;
  document.querySelectorAll(".pkg").forEach((li) => li.classList.toggle("on", li.dataset.key === key));
  const nodes = new Map(), edges = [];
  const add = (k, layer, extra) => {
    const cur = nodes.get(k);
    if (cur) { cur.layer = Math.min(cur.layer, layer); return; }
    nodes.set(k, { key: k, kind: kindFromKey(k), name: nameFromKey(k), layer, ...extra });
  };
  const chains = p.chains || [];
  const depth = Math.max(1, ...chains.map((c) => c.edges.length));
  add(p.key, depth, { kind: "dependency", name: p.name, glow: vulnFor(p.key).length > 0, alarm: vulnFor(p.key).length > 0 });
  for (const c of chains) {
    add(c.start.key, 0, { kind: c.start.kind, name: c.start.name, role: "start", security: true });
    c.edges.forEach((e, i) => {
      add(e.src, i, {});
      add(e.dst, e.dst === p.key ? depth : i + 1, e.path ? { path: e.path, line: e.line } : {});
      edges.push({ src: e.src, dst: e.dst, kind: e.kind, provenance: e.provenance });
    });
  }
  if (!chains.length) {
    for (const imp of p.importers.slice(0, 40)) {
      add(imp.key, 0, { kind: kindFromKey(imp.key), path: imp.path, line: imp.line, tipExtra: imp.test_only ? "test only" : null });
      edges.push({ src: imp.key, dst: p.key, kind: "imports", provenance: imp.provenance });
    }
  }
  for (const n of nodes.values()) if (n.kind === "symbol" || n.kind === "function") n.kind = "function";
  // One horizontal lane per chain: a node shared by several chains sits between their lanes.
  const lanes = new Map();
  const shown = chains.length ? chains : p.importers.slice(0, 40).map((imp) => ({ start: { key: imp.key }, edges: [] }));
  shown.forEach((c, i) => [c.start.key, ...c.edges.map((e) => e.dst)].forEach((k) => { if (!lanes.has(k)) lanes.set(k, []); lanes.get(k).push(i); }));
  for (const n of nodes.values()) {
    const l = lanes.get(n.key);
    n.lane = n.key === p.key ? 0 : l ? l.reduce((a, b) => a + b, 0) / l.length - (shown.length - 1) / 2 : 0;
  }
  views.paths.clear();
  views.paths.setData({ nodes: [...nodes.values()], edges }, { quiet: true });
  fill($("paths-crumb"), shortRepo(pathsState.repo), "  ›  ", el("b", {}, p.name), "  ·  ",
    el("span", { class: "badge " + p.evidence }, p.evidence), chains.length ? `  ·  ${chains.length} of ${p.chains_total} chain(s)` : "  ·  importers only");
  fill($("chain-list"), ...chains.slice(0, 30).map((c, i) => {
    const hops = [c.start.name, ...c.edges.map((e) => nameFromKey(e.dst))];
    return el("div", { class: "chain", role: "button", tabindex: "0", onkeydown: keyActivate, onclick: (ev) => {
      document.querySelectorAll(".chain").forEach((x) => x.classList.toggle("on", x === ev.currentTarget));
      views.paths.highlight([c.start.key, ...c.edges.map((e) => e.dst)], c.edges.map((e) => ({ src: e.src, dst: e.dst, kind: e.kind })), true);
    } },
      el("div", { class: "meta" }, `#${i + 1} · ${c.grade} · ${c.length} hop(s) · confidence ${c.confidence} · ${c.provenance}`),
      el("div", { class: "hops" }, ...hops.flatMap((h, j) => (j ? [el("span", {}, "→"), el("span", {}, h)] : [el("span", {}, h)]))));
  }));
  views.paths.o.bottomInset = chains.length ? $("chain-list").offsetHeight + 16 : 0;
  setTimeout(() => views.paths.fit(null, false), 20); setTimeout(() => views.paths.fit(), 900);
  if (chains.length) views.paths.highlight([chains[0].start.key, ...chains[0].edges.map((e) => e.dst)], chains[0].edges, true);
}
function openPaths(repo, depKey) {
  show("paths");
  const sel = $("paths-repo");
  const r = repo || state.scope || (state.atlas && state.atlas.edges.filter((e) => e.dst === depKey).map((e) => state.atlas.nodes.find((n) => n.key === e.src)).filter(Boolean).map((n) => n.repo)[0]);
  if (r && [...sel.options].some((o) => o.value === r)) { sel.value = r; loadReach(r, depKey); }
}

// ---------- impact ----------
views.impact = new GraphView($("impact-canvas"), {
  nodeColor: (d) => (d.role === "changed" ? "#ffffff" : kindOf(d.kind).color),
  radius: (d) => (d.role === "changed" ? 9 : d.security ? 7 : d.kind === "test" ? 4 : 5),
  shape: (d) => kindOf(d.kind).shape,
  label: (d) => d.name,
  alwaysLabel: (d) => d.role === "changed" || d.security,
  edgeColor: (e) => edgeOf(e.kind).color,
  linkDistance: () => 40, linkStrength: () => 0.2, charge: -90,
  target: (d) => ({ r: impactRing(d.ring), k: d.ring ? 0.9 : 0.6 }),
  backdrop: (ctx, g) => {
    const [cx, cy] = g.toScreen(0, 0);
    for (let i = 1; i <= impactState.rings; i++) {
      const r = impactRing(i) * g.cam.k, last = i === impactState.rings && impactState.tests;
      ctx.strokeStyle = last ? "rgba(95,211,141,0.22)" : "rgba(110,168,255," + (0.22 - i * 0.03) + ")";
      ctx.setLineDash(last ? [3, 6] : []); ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke();
      ctx.setLineDash([]); ctx.fillStyle = "rgba(139,154,157,0.75)"; ctx.font = "11px ui-monospace, monospace";
      ctx.fillText(last ? "tests" : "hop " + i, cx + 6, cy - r - 6);
    }
  },
  onSelect: (d) => openInspector(d.key, "impact"),
  onHover: (d, x, y) => showTip(d, x, y, $("impact-canvas").parentElement),
  onBackground: () => { inspector.hidden = true; },
  empty: "Enter changed files to see the blast radius.",
});
const impactState = { rings: 0, tests: false };
function impactRing(ring) { return ring ? 70 + ring * 190 : 45; }
async function loadImpactRepos() {
  const sel = $("impact-repo");
  if (sel.options.length) return;
  if (!state.stats) await loadScopes();
  const repos = state.stats.repos || {};
  const names = Object.keys(repos).filter(Boolean).sort();
  fill(sel, ...names.map((r) => el("option", { value: r }, shortRepo(r))));
  // "All repositories" is scope "": no option has that value, so fall back to the largest repository.
  const largest = names.slice().sort((a, b) => (repos[b].files || 0) - (repos[a].files || 0))[0];
  sel.value = state.scope && repos[state.scope] ? state.scope : largest || "";
}
$("impact-last").addEventListener("click", async () => {
  const btn = $("impact-last"), repo = $("impact-repo").value;
  if (!repo) return;
  btn.disabled = true;
  try {
    const d = await api("lastchange", { repo });
    if (!d.files.length) { toast("No recorded edit to this repository yet. It appears after the next record that sees an added or changed file."); return; }
    $("impact-files").value = d.files.join("\n");
    toast(`${d.files.length} file(s) from snapshot #${d.snapshot}, ${ago(d.taken)}`, true);
    runImpact();
  } catch (e) { toast("Could not read the last change: " + e.message); }
  finally { btn.disabled = false; }
});
loaders.impact = loadImpactRepos;
$("impact-depth").addEventListener("input", (ev) => { $("impact-depth-out").textContent = ev.target.value; });
$("impact-form").addEventListener("submit", (ev) => { ev.preventDefault(); runImpact(); });
async function runImpactFor(repo, path) {
  show("impact");
  await loadImpactRepos();
  $("impact-repo").value = repo; $("impact-files").value = path;
  runImpact();
}
async function runImpact() {
  const out = $("impact-out");
  fill(out, el("p", { class: "empty" }, el("span", { class: "spinner" }), " Walking the graph…"));
  try {
    const depth = Number($("impact-depth").value);
    const d = await api("impact", {
      repo: $("impact-repo").value, depth,
      files: $("impact-files").value.split("\n").map((s) => s.trim()).filter(Boolean).join(","),
    });
    const nodes = new Map(), edges = new Map();
    for (const n of d.changed_nodes) nodes.set(n.key, { ...n, role: "changed", ring: 0, glow: true });
    for (const n of d.affected) if (!nodes.has(n.key)) nodes.set(n.key, { ...n, ring: n.depth, alarm: n.security && n.kind === "vulnerability" });
    for (const t of d.tests) if (!nodes.has(t.key)) nodes.set(t.key, { ...t, kind: "test", ring: depth + 1 });
    for (const n of d.affected) {
      const via = n.via || [];
      for (let i = 1; i < via.length; i++) {
        if (nodes.has(via[i - 1]) && nodes.has(via[i])) edges.set(via[i - 1] + ">" + via[i], { src: via[i - 1], dst: via[i], kind: i === via.length - 1 ? n.edge : "calls", provenance: "observed" });
      }
    }
    impactState.rings = depth + (d.tests.length ? 1 : 0); impactState.tests = d.tests.length > 0;
    views.impact.clear();
    views.impact.setData({ nodes: [...nodes.values()], edges: [...edges.values()] }, { quiet: true });
    setTimeout(() => views.impact.fit(null, false), 20); setTimeout(() => views.impact.fit(), 1200);
    const row = (n) => el("div", { class: "item", role: "button", tabindex: "0", onkeydown: keyActivate, onclick: () => { views.impact.select(n.key, { fly: true }); openInspector(n.key, "impact"); } },
      el("span", { class: "kd", fg: kindOf(n.kind).color }, n.kind), el("span", { class: "nm", title: n.key }, n.name || n.key), el("span", { class: "dp" }, n.depth ?? ""));
    const tile = (n, l, c) => { const t = el("div", { class: "tile" }, el("div", { class: "n" }, fmt(n)), el("div", { class: "l" }, l)); t.style.setProperty("--accent", c); return t; };
    const hi = d.highlighted || d.affected.filter((n) => n.security);
    const risk = d.risk || {};
    fill(out, 
      risk.level ? el("div", { class: "risk " + risk.level, role: "status" },
        el("span", { class: "dot" }), el("div", {},
          el("b", {}, `Risk: ${risk.level}`), el("span", { class: "muted small" }, " — " + (risk.reason || "")),
          risk.counts ? el("p", { class: "muted small" }, `${risk.counts.blockers || 0} blocker(s) · ${risk.counts.inferred_edges || 0} inferred edge(s) · ${risk.counts.stale_files || 0} file(s) older than ${d.stale_days || 30} days`) : null)) : null,
      el("div", { class: "impact-sum" }, tile(d.changed_nodes.length, "changed", "#e6ecec"), tile(d.affected.length, "affected", "#6ea8ff"),
        tile(hi.length, "security", "#ff9f6b"), tile(d.tests.length, "tests to run", "#5fd38d")),
      el("div", { class: "list-block" },
        d.blockers && d.blockers.length ? [el("h2", {}, `Before you change this · ${d.blockers.length}`),
          ...d.blockers.map((b) => el("div", { class: "blocker " + (b.severity || "medium") }, el("b", {}, b.kind === "stale-index" ? "Stale" : "Inferred path"), el("span", {}, b.text)))] : null,
        d.unknowns.length ? [el("h2", {}, "Unknowns"), ...d.unknowns.map((u) => el("div", { class: "unknown" }, u))] : null,
        hi.length ? [el("h2", {}, "Security nodes in reach"), ...hi.map(row)] : null,
        el("h2", {}, `Affected · ${fmt(d.affected.length)}`), ...d.affected.slice(0, 300).map(row),
        el("h2", {}, `Tests to run · ${fmt(d.tests.length)}`), ...d.tests.map((t) => row({ ...t, kind: "test" }))));
  } catch (e) { fill(out, el("p", { class: "empty" }, e.message)); }
}

// ---------- network ----------
const STATUS_COLOR = { up: "#5fd38d", "no-answer": "#ff6b6b", denied: "#f7b83d", unknown: "#8b9a9d" };
const PORT_COLOR = { open: "#5fd38d", closed: "#f7b83d", filtered: "#ff6b6b", error: "#ff6b6b", denied: "#5d6d70" };
views.network = new GraphView($("net-canvas"), {
  nodeColor: (d) => d.color || kindOf(d.kind).color,
  radius: (d) => ({ observer: 13, subnet: 8, host: 7, port: 3 })[d.role] || 5,
  shape: (d) => ({ observer: "hexagon", subnet: "diamond", host: "circle", port: "circle" })[d.role] || "circle",
  label: (d) => d.label || d.name,
  alwaysLabel: (d) => d.role !== "port",
  edgeColor: (e) => e.color || "#3f5a61",
  linkDistance: (e) => ({ route: 110, port: 16 })[e.kind] || 60,
  linkStrength: (e) => (e.kind === "port" ? 1 : 0.3), charge: -120,
  target: (d) => (d.role === "observer" ? { x: 0, y: 0, k: 1 } : d.role === "subnet" ? { r: 120, k: 0.4 } : d.role === "host" ? { r: d.host && d.host.status !== "up" ? 380 : 290, k: 0.3 } : null),
  onSelect: (d) => openHost(d),
  onHover: (d, x, y) => showTip(d, x, y, $("net-canvas").parentElement),
  onBackground: () => { inspector.hidden = true; },
  empty: "No observe run yet.",
});
function subnetOf(addr) { if (!addr || !addr.includes(".")) return addr && addr.includes(":") ? "IPv6" : "unresolved"; return addr.split(".").slice(0, 3).join(".") + ".0/24"; }
function spark(history, w = 54, h = 14) {
  const vals = history.map(([s, l]) => (s === "open" || s === "closed") && l != null ? l : null);
  const nums = vals.filter((v) => v != null);
  if (!nums.length) return null;
  const s = svg("svg", { class: "spark", viewBox: `0 0 ${w} ${h}`, width: w, height: h });
  const max = Math.max(...nums, 1), step = history.length > 1 ? w / (history.length - 1) : w;
  const pts = vals.map((v, i) => (v == null ? null : `${(i * step).toFixed(1)},${(h - 1 - (v / max) * (h - 2)).toFixed(1)}`)).filter(Boolean);
  s.append(svg("polyline", { points: pts.join(" "), stroke: "#4fd6cf", fill: "none" }));
  history.forEach(([st], i) => { if (st === "filtered" || st === "error") s.append(svg("circle", { cx: (i * step).toFixed(1), cy: h - 2, r: 1.4, fill: "#ff6b6b" })); });
  return s;
}
async function loadNetwork(live) {
  try {
    const d = await api("map", { history: 30 });
    state.mapData = d;
    const run = d.live.run;
    const hosts = d.live.hosts;
    const tally = { up: 0, "no-answer": 0, denied: 0 };
    hosts.forEach((h) => { tally[h.status] = (tally[h.status] || 0) + 1; });
    const ports = hosts.flatMap((h) => h.ports);
    const lat = ports.map((p) => p.latency_ms).filter((v) => v != null).sort((a, b) => a - b);
    const probe = run
      ? `Run #${run.id}, ${ago(run.finished)} (${fmt(d.live.runs)} runs kept). One TCP connect per listed port, nothing sent. A refused connect still proves the host is up.`
      : "No observe run yet. Configure [observe] in the operator config and run: phrour-repograph observe";
    // Who owns the network answer. Photophore wins, because up freezes observe while its inventory
    // is in the store, so this map then shows the last run from before the freeze.
    const SOURCE_NOTE = {
      photophore: " Network source: Photophore's inventory below. Our own probes stay off while it is here, so this map holds the last run from before that freeze.",
      observe: " Network source: our own observe probes.",
      none: " No network source yet: import a Photophore inventory or set [observe] targets.",
    };
    $("net-run").textContent = probe + (SOURCE_NOTE[d.source] || "");
    const t = (n, l, c) => el("div", { class: "t" }, el("b", { fg: c }, n), el("span", {}, l));
    fill($("net-tally"), t(fmt(tally.up), "up", "#5fd38d"), t(fmt(tally["no-answer"]), "no answer", "#ff6b6b"),
      t(`${ports.filter((p) => p.state === "open").length}/${ports.length}`, "ports open"), t(lat.length ? lat[Math.floor(lat.length / 2)].toFixed(1) + "ms" : "–", "median"));
    const order = { "no-answer": 0, denied: 1, unknown: 2, up: 3 };
    const ipNum = (a) => (a || "").split(".").reduce((x, o) => x * 256 + (Number(o) || 0), 0);
    const sorted = [...hosts].sort((a, b) => (order[a.status] ?? 2) - (order[b.status] ?? 2) || ipNum(a.address) - ipNum(b.address));
    fill($("host-list"), ...sorted.map((h) => {
      const hist = h.ports.flatMap((p) => p.history || []);
      const okRuns = hist.filter(([s]) => s === "open" || s === "closed").length;
      return el("div", { class: "host", role: "button", tabindex: "0", onkeydown: keyActivate, "data-key": "host:" + h.target + ":" + h.name, onclick: () => { const k = "host:" + h.target + ":" + h.name; views.network.select(k, { fly: true }); openHost(views.network.nodes.get(k).d); } },
        el("div", { class: "h" }, el("span", { class: "dot " + h.status, title: h.status }), h.name || h.target, el("span", { class: "ad" }, h.address || "")),
        el("div", { class: "ports" }, ...h.ports.map((p) => el("span", { class: "port " + p.state, title: `${p.state}${p.detail ? " · " + p.detail : ""}` },
          `${p.port}${p.latency_ms != null ? " " + p.latency_ms.toFixed(1) + "ms" : ""}`, spark(p.history || [])))),
        hist.length ? el("div", { class: "muted small" }, `answered ${Math.round(100 * okRuns / hist.length)}% of the last ${hist.length} probes`) : null);
    }));
    // graph
    const nodes = [{ key: "observer", role: "observer", name: "observer", label: "this machine", kind: "host", color: "#4fd6cf", glow: true }];
    const edges = [];
    const subnets = new Set();
    const allNets = new Set(hosts.map((h) => subnetOf(h.address)));
    const hubOf = (h) => (allNets.size > 1 ? "subnet:" + subnetOf(h.address) : "observer");
    if (allNets.size === 1) nodes[0].label = "this machine → " + [...allNets][0];
    for (const h of hosts) {
      const sn = subnetOf(h.address);
      if (allNets.size > 1 && !subnets.has(sn)) { subnets.add(sn); nodes.push({ key: "subnet:" + sn, role: "subnet", name: sn, kind: "service", color: "#6ea8ff" }); edges.push({ src: "observer", dst: "subnet:" + sn, kind: "route", provenance: "observed" }); }
      const hk = "host:" + h.target + ":" + h.name;
      nodes.push({ key: hk, role: "host", name: h.name || h.target, kind: "host", color: STATUS_COLOR[h.status] || "#8b9a9d", alarm: h.status === "no-answer", host: h,
        path: h.address, tipExtra: `${h.status} · ${h.ports.map((p) => p.port + " " + p.state).join(", ")}` });
      edges.push({ src: hubOf(h), dst: hk, kind: "route", provenance: h.status === "up" ? "observed" : "inferred", color: h.status === "up" ? "#2f5f4a" : "#5f2f33" });
      for (const p of h.ports) {
        const pk = hk + "/" + p.port;
        nodes.push({ key: pk, role: "port", name: String(p.port), kind: "port", color: PORT_COLOR[p.state] || "#8b9a9d", tipExtra: `${p.state}${p.latency_ms != null ? " · " + p.latency_ms.toFixed(1) + " ms" : ""}` });
        edges.push({ src: hk, dst: pk, kind: "port", provenance: p.state === "open" ? "observed" : "inferred", color: PORT_COLOR[p.state] });
      }
    }
    const first = views.network.nodes.size === 0;
    views.network.setData({ nodes, edges }, { quiet: first });
    if (first) { setTimeout(() => views.network.fit(null, false), 20); setTimeout(() => views.network.fit(), 1500); }
    if (live || first) {
      sorted.forEach((h, i) => setTimeout(() => {
        const hk = "host:" + h.target + ":" + h.name, hub = hubOf(h);
        if (hub !== "observer") views.network.pulse("observer", hub, STATUS_COLOR[h.status], 700);
        setTimeout(() => views.network.pulse(hub, hk, STATUS_COLOR[h.status], 1100), hub === "observer" ? 0 : 650);
      }, i * 45));
    }
    fill($("net-legend"), ...[["up", "#5fd38d"], ["no answer", "#ff6b6b"], ["port closed", "#f7b83d"], ["port filtered", "#ff6b6b"]].map(([l, c]) =>
      el("span", {}, svg("svg", { viewBox: "0 0 12 12" }, svg("circle", { cx: 6, cy: 6, r: 5, fill: c })), l)));
    return { tally, run };
  } catch (e) { toast("Network: " + e.message); return null; }
}
loaders.network = () => { loadNetwork(false); loadObserved(); };

// Photophore's inventory: a second, clearly labelled source beside the ping map. Photophore
// scans the network; our own observe probes are the only thing the ping map draws.
async function loadObserved() {
  const list = $("obs-list"), summary = $("obs-summary");
  try {
    const d = await api("observed");
    const when = d.observed_at && (d.observed_at.newest || d.observed_at.oldest);
    if (!d.hosts) {
      summary.textContent = "No Photophore import yet.";
      fill(list, el("p", { class: "empty" }, "No Photophore inventory in this store. Import one with ",
        el("code", {}, "phrour-repograph import-observed FILE"), "."));
      return;
    }
    summary.textContent = `${fmt(d.hosts)} ${d.hosts === 1 ? "host" : "hosts"} · ${fmt(d.ports)} ports · ` +
      `${fmt(d.services)} services · ${fmt(d.ai_services)} AI services` + (when ? ` · updated ${when}` : "");
    fill(list, ...d.rows.map(observedRow));
  } catch (e) {
    summary.textContent = "Inventory unavailable.";
    fill(list, el("p", { class: "empty" }, e.message));
  }
}
function observedRow(row) {
  const key = "host:observed:" + row.address;
  const ports = row.ports || [], services = row.services || [], ai = row.ai_services || [];
  const aiPorts = new Set(ai.map(Number));
  return el("div", { class: "host obs-host", role: "button", tabindex: "0", onkeydown: keyActivate, "data-key": key,
    "aria-label": `${row.address}: ${ports.length} ports, ${services.length} services, ${ai.length} AI services. Open the host node.`,
    onclick: () => openObserved(key) },
    el("div", { class: "h" }, el("b", {}, row.address),
      el("span", { class: "ad" }, `${ports.length} port${ports.length === 1 ? "" : "s"}`)),
    ports.length ? el("div", { class: "ports" }, ports.map((n) => el("span", {
      class: "port" + (aiPorts.has(Number(n)) ? " ai" : ""), title: aiPorts.has(Number(n)) ? "AI service" : null }, String(n)))) : null,
    services.length ? el("div", { class: "svc muted small" }, "Services: " + services.join(", ")) : null,
    ai.length ? el("div", { class: "svc muted small" }, "AI ports: " + ai.join(", ")) : null);
}
async function openObserved(key) {
  try { await api("node", { key }); }
  catch { toast("This host has no graph node. Import the inventory first."); return; }
  openInspector(key, "network");
}
function openHost(d) {
  if (!d || !d.host) { if (d && d.role === "port") return; return; }
  const h = d.host;
  inspector.hidden = false;
  fill($("insp-body"), 
    el("div", { class: "insp-kind", fg: STATUS_COLOR[h.status] }, el("i", { bg: STATUS_COLOR[h.status] }), "host · " + h.status),
    el("div", { class: "insp-name" }, h.name || h.target),
    el("div", { class: "insp-key" }, el("span", {}, `${h.target} → ${h.address || "unresolved"}`)),
    h.node ? el("div", { class: "actions" }, el("button", { onclick: () => revealInAtlas(h.node) }, "Show graph node")) : null,
    el("h2", {}, "Ports"),
    ...h.ports.map((p) => el("div", { class: "erow" }, el("i", { bg: PORT_COLOR[p.state] }),
      el("span", { class: "nm" }, `${p.port}/${p.protocol || "tcp"} · ${p.state}${p.latency_ms != null ? " · " + p.latency_ms.toFixed(1) + " ms" : ""}`),
      spark(p.history || [], 120, 22))),
    el("p", { class: "muted small" }, "Latency over the kept runs, oldest left. Red dots: no answer."),
  );
}

// ---------- changes: what moved since you last looked ----------
const SEV = ["critical", "high", "medium", "low", "info"];
const SEV_COLOR = { critical: "#ff4d6d", high: "#ff8a5c", medium: "#f7b83d", low: "#6ea8ff", info: "#6f8285" };
const ICON = {
  endpoint: "M4 20 12 4l8 16Z", dependency: "M12 3 21 12 12 21 3 12Z", reach: "M4 18h4l4-12h4l4 6",
  advisory: "M12 3 2 20h20ZM12 10v4M12 17v.5", security: "M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6Z",
  host: "M4 5h16v10H4ZM8 19h8M12 15v4", port: "M5 12h14M12 5v14", code: "M9 7 4 12l5 5M15 7l5 5-5 5",
  repository: "M5 4h11l3 3v13H5Z", target: "M12 12m-8 0a8 8 0 1 0 16 0a8 8 0 1 0-16 0M12 12m-3 0a3 3 0 1 0 6 0a3 3 0 1 0-6 0",
};
function iconFor(type) {
  const head = type.split(".")[0];
  const d = ICON[head === "advisory" ? "advisory" : head] || ICON.code;
  return svg("svg", { viewBox: "0 0 24 24" }, svg("path", { d }));
}
const watch = {
  list: store.get("watch", []),
  has(key) { return this.list.some((w) => w.key === key); },
  toggle(item) {
    this.list = this.has(item.key) ? this.list.filter((w) => w.key !== item.key) : [...this.list, item].slice(-200);
    store.set("watch", this.list);
    markWatched();
    if (state.view === "changes") loadChanges();
    return this.has(item.key);
  },
};
const changes = {
  range: store.get("chRange", "new"), min: store.get("chMin", "info"), watchOnly: false,
  seen: store.get("seenEvent", null), data: null, newest: 0, open: new Set(),
};
function markWatched() {
  for (const [key, n] of views.atlas.nodes) n.d.watched = watch.has(key) || (n.d.kind === "repository" && watch.has("repo:" + n.d.repo));
  views.atlas.request();
}
function eventIsNew(e) { return changes.seen != null && e.id > changes.seen; }
async function loadChanges() {
  // All severities come back: the tiles count the whole range, the list shows changes.min and up.
  const params = { severity: "info", repo: state.scope, limit: 400 };
  if (changes.range === "new" && changes.seen != null) params.after = changes.seen;
  else if (changes.range === "24h" || changes.range === "7d") params.since = changes.range;
  if (changes.watchOnly) params.watch = watch.list.map((w) => w.key.startsWith("repo:") ? w.key.slice(5) : w.key);
  try {
    const [d, week] = await Promise.all([
      api("changes", params, true),
      api("changes", { since: "7d", limit: 1000, snapshots: 0, repo: state.scope }),
    ]);
    const keep = SEV.slice(0, SEV.indexOf(changes.min) + 1);
    d.all = d.events; d.events = d.all.filter((e) => keep.includes(e.severity));
    changes.data = d; changes.newest = d.newest;
    // A first visit has no mark yet: show the backlog as "recent", and count new events from now on.
    changes.firstVisit = changes.seen == null;
    if (changes.seen == null) { changes.seen = d.newest; store.set("seenEvent", d.newest); }
    renderChanges(d, week.events);
  } catch (e) { toast("Changes: " + e.message); }
}
loaders.changes = loadChanges;
function renderChanges(d, week) {
  for (const b of document.querySelectorAll("#ch-range button")) { const on = b.dataset.range === changes.range; b.classList.toggle("on", on); b.setAttribute("aria-pressed", String(on)); }
  for (const b of document.querySelectorAll("#ch-min button")) { const on = b.dataset.min === changes.min; b.classList.toggle("on", on); b.setAttribute("aria-pressed", String(on)); }
  pressed("ch-watch", changes.watchOnly);
  const unseen = d.events.filter(eventIsNew).length;
  $("ch-title").textContent = changes.range !== "new" ? "Changes"
    : changes.firstVisit ? (d.events.length ? "Recent changes" : "No changes recorded yet")
    : unseen ? `${fmt(unseen)} new since your last visit` : "Nothing new since your last visit";
  $("ch-meta").textContent = d.recording
    ? `history.db · ${fmt(d.snapshots.length)} recent snapshot(s) · last check ${d.checked ? ago(d.checked) : "never"}${state.scope ? " · " + shortRepo(state.scope) : ""}`
    : "No history yet.";
  if (changes.firstVisit && d.recording) $("ch-meta").textContent += " · new events count from this visit";
  const counts = Object.fromEntries(SEV.map((s) => [s, 0]));
  for (const e of d.all || d.events) counts[e.severity]++;
  fill($("ch-sev"), ...SEV.map((s) => {
    const t = el("button", { type: "button", class: "sev" + (counts[s] ? "" : " zero"), "aria-pressed": String(changes.min === s && s !== "info"),
      title: s === "info" ? "Show every event" : `Show ${s} and worse`,
      onclick: () => { changes.min = changes.min === s ? "info" : s; store.set("chMin", changes.min); loadChanges(); } },
      el("b", {}, fmt(counts[s])), el("span", {}, s));
    t.style.setProperty("--c", SEV_COLOR[s]); return t;
  }));
  renderTimeline(week);
  const list = $("ch-list");
  if (!d.recording) {
    fill(list, el("li", { class: "empty-hero" }, el("b", {}, "Start recording history"),
      "Run ", el("code", {}, "phrour-repograph record"), " after each index. The first run is the baseline; every later run shows here as new endpoints, packages, reach, advisories and network changes."));
  } else if (!d.events.length) {
    fill(list, el("li", { class: "empty-hero" }, el("b", {}, changes.range === "new" ? "You are up to date" : "No events in this range"),
      changes.watchOnly && !watch.list.length ? "Star a node or a repository in the inspector to watch it." : "The store is recorded on every refresh. New events appear here live."));
  } else {
    const rows = [];
    let day = null;
    for (const e of d.events) {
      const dd = new Date(e.at).toLocaleDateString("en-GB", { weekday: "long", day: "numeric", month: "short" });
      if (dd !== day) { day = dd; rows.push(el("li", { class: "day" }, dd)); }
      rows.push(eventCard(e));
    }
    fill(list, ...rows);
  }
  renderWatchlist(week);
  fill($("ch-snaps"), ...(d.snapshots || []).slice(0, 12).map((s) => el("li", {},
    el("span", {}, `#${s.id} ${ago(s.taken)}`), el("span", {}, s.baseline ? "baseline" : `${fmt(s.changes)} chg · ${fmt(s.events)} ev`))));
  updateBadge();
}
function eventCard(e) {
  const card = el("li", { class: "ev" + (eventIsNew(e) ? " new" : "") });
  card.style.setProperty("--c", SEV_COLOR[e.severity]);
  const acts = [];
  const target = e.subject || (e.repo ? "repo:" + e.repo : "");
  const gone = /\.(removed)$/.test(e.type);
  if (e.type.startsWith("reach.")) acts.push(el("button", { onclick: () => openPaths(e.repo, e.subject) }, "Path"));
  else if (/^(host|port|target)\./.test(e.type)) acts.push(el("button", { onclick: () => { show("network"); setTimeout(() => views.network.nodes.has(e.subject) && views.network.select(e.subject, { fly: true }), 400); } }, "Map"));
  else if (e.type === "code.changed" && e.snapshot) acts.push(el("button", { onclick: () => toggleDetail(card, e) }, "Details"));
  else if (e.subject && !gone) acts.push(el("button", { onclick: () => revealInAtlas(e.subject) }, "Show"));
  if (target) {
    const on = watch.has(target);
    const st = el("button", { class: "st" + (on ? " on" : ""), title: on ? "Stop watching" : "Watch: star it and filter the feed to it", "aria-label": "Watch", "aria-pressed": String(on) }, "★");
    st.addEventListener("click", () => { const now = watch.toggle({ key: target, name: e.subject ? nameFromKey(e.subject) : shortRepo(e.repo), kind: e.subject ? kindFromKey(e.subject) : "repository" }); st.classList.toggle("on", now); st.setAttribute("aria-pressed", String(now)); st.title = now ? "Stop watching" : "Watch: star it and filter the feed to it"; });
    acts.push(st);
  }
  const sub = [el("span", { class: "sv" }, e.severity), el("span", {}, ago(e.at))];
  if (e.repo) sub.push(el("span", {}, shortRepo(e.repo)));
  if (e.detail && e.detail.evidence) sub.push(el("span", {}, e.detail.evidence));
  card.append(el("div", { class: "ico" }, iconFor(e.type)), el("div", {}, el("div", { class: "tt" }, e.title), el("div", { class: "sub" }, ...sub)), el("div", { class: "act" }, ...acts));
  if (changes.open.has(e.id)) toggleDetail(card, e, true);
  return card;
}
async function toggleDetail(card, e, force) {
  const old = card.querySelector(".more");
  if (old && !force) { old.remove(); changes.open.delete(e.id); return; }
  changes.open.add(e.id);
  const box = el("div", { class: "more" }, el("span", { class: "muted" }, "Loading…"));
  card.append(box);
  try {
    const d = await api("snapshot", { id: e.snapshot, repo: e.repo, limit: 300 });
    const nodes = d.changes.filter((c) => c.what === "node");
    const rows = (nodes.length ? nodes : d.changes).map((c) => {
      const actionable = c.op !== "-" && c.what === "node";
      return el("div", { title: c.key, role: actionable ? "button" : null, tabindex: actionable ? "0" : null,
        onkeydown: actionable ? keyActivate : null, onclick: () => c.op !== "-" && c.what === "node" && revealInAtlas(c.key) },
        el("span", { class: "op " + { "+": "op-add", "-": "op-del", "~": "op-mod" }[c.op] }, c.op === "~" ? "~" : c.op),
        el("span", {}, c.kind), el("span", {}, c.name), c.path ? el("span", { class: "muted" }, c.path) : null);
    });
    const edges = d.changes.filter((c) => c.what === "edge").length;
    fill(box, ...rows, el("span", { class: "muted" }, `${fmt(d.total)} raw change(s)${edges ? `, ${fmt(edges)} link(s)` : ""}${d.total > d.changes.length ? `; first ${d.changes.length} shown` : ""}`));
  } catch (err) { fill(box, el("span", { class: "muted" }, err.message)); }
}
function renderTimeline(events) {
  const W = 1000, H = 52, buckets = 28, span = 7 * 864e5, end = Date.now(), start = end - span;
  const bins = Array.from({ length: buckets }, () => Object.fromEntries(SEV.map((s) => [s, 0])));
  for (const e of events) {
    const t = Date.parse(e.at); if (!(t >= start)) continue;
    bins[Math.min(buckets - 1, Math.floor((t - start) / span * buckets))][e.severity]++;
  }
  const max = Math.max(1, ...bins.map((b) => SEV.reduce((a, s) => a + b[s], 0)));
  const bw = W / buckets;
  const g = svg("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": "Events per 6 hours over the last 7 days" });
  bins.forEach((b, i) => {
    let y = H;
    const total = SEV.reduce((a, s) => a + b[s], 0);
    g.append(svg("rect", { x: i * bw + 2, y: H - 3, width: bw - 4, height: 3, rx: 1.5, fill: "#ffffff", "fill-opacity": 0.07 }));
    if (!total) return;
    for (const s of [...SEV].reverse()) {
      if (!b[s]) continue;
      const h = Math.max(3, (H - 4) * b[s] / max);
      y -= h;
      const r = svg("rect", { x: i * bw + 2, y, width: bw - 4, height: h - 1, rx: 2, fill: SEV_COLOR[s] });
      r.append(svg("title", {}, `${b[s]} ${s}`));
      g.append(r);
    }
  });
  const axis = el("div", { class: "axis" }, ...["-7d", "-6d", "-5d", "-4d", "-3d", "-2d", "-1d", "now"].map((t) => el("span", {}, t)));
  fill($("ch-timeline"), g, axis);
}
function renderWatchlist(week) {
  const box = $("ch-watchlist");
  if (!watch.list.length) { fill(box, el("p", { class: "muted small" }, "Star any node, package, host or repository (★ in the inspector or on an event) to follow it here.")); return; }
  const hits = (w) => week.filter((e) => e.subject === w.key || e.owner === w.key || (w.key.startsWith("repo:") && e.repo === w.key.slice(5))).length;
  fill(box, ...watch.list.map((w) => {
    const n = hits(w);
    return el("div", { class: "w", title: w.key, onclick: () => (w.key.startsWith("repo:") ? ($("scope").value = w.key.slice(5), $("scope").dispatchEvent(new Event("change"))) : revealInAtlas(w.key)) },
      el("i", { bg: kindOf(w.kind).color }), el("span", {}, w.name), n ? el("b", {}, `${n} this week`) : null,
      el("button", { "aria-label": "Stop watching", onclick: (ev) => { ev.stopPropagation(); watch.toggle(w); } }, "×"));
  }));
}
function markSeen() {
  if (!changes.newest) return;
  changes.seen = changes.newest; store.set("seenEvent", changes.seen); updateBadge(0);
}
async function updateBadge(force) {
  const b = $("badge");
  let n = force;
  let worst = "info";
  if (n == null) {
    if (changes.seen == null) { b.hidden = true; return; }
    try {
      const d = await api("changes", { after: changes.seen, severity: "medium", limit: 100, snapshots: 0 });
      n = d.events.length;
      worst = d.events.reduce((w, e) => (SEV.indexOf(e.severity) < SEV.indexOf(w) ? e.severity : w), "info");
    } catch { n = 0; }
  }
  b.hidden = !n; b.textContent = n > 99 ? "99+" : String(n);
  b.classList.toggle("calm", !/critical|high/.test(worst));
  document.title = (n ? `(${n}) ` : "") + "PhrourRepograph";
}
document.querySelectorAll("#ch-range button").forEach((b) => b.addEventListener("click", () => { changes.range = b.dataset.range; store.set("chRange", changes.range); loadChanges(); }));
document.querySelectorAll("#ch-min button").forEach((b) => b.addEventListener("click", () => { changes.min = b.dataset.min; store.set("chMin", changes.min); loadChanges(); }));
$("ch-watch").addEventListener("click", () => { changes.watchOnly = !changes.watchOnly; loadChanges(); });
$("ch-seen").addEventListener("click", () => { markSeen(); loadChanges(); toast("All events marked as seen.", true); });
$("ch-digest").addEventListener("click", async () => {
  const ev = (changes.data && changes.data.events) || [];
  const lines = [`## Repograph changes (${new Date().toISOString().slice(0, 16).replace("T", " ")} UTC)`, ""];
  for (const s of SEV) {
    const g = ev.filter((e) => e.severity === s); if (!g.length) continue;
    lines.push(`### ${s[0].toUpperCase() + s.slice(1)} (${g.length})`, ...g.map((e) => `- ${e.title} (${e.at.slice(0, 16).replace("T", " ")} UTC)`), "");
  }
  try { await navigator.clipboard.writeText(ev.length ? lines.join("\n").trim() : lines[0] + "\n\nNo changes."); toast(`Digest copied: ${ev.length} event(s).`, true); }
  catch { toast("No clipboard access in this context."); }
});

// atlas overlay: what changed in the last 24 hours
state.recentOn = store.get("recentOn", true);
async function loadRecent() {
  if (!state.recentOn) { for (const n of views.atlas.nodes.values()) n.d.change = null; views.atlas.request(); return; }
  try {
    const d = await api("recent", { hours: 24 });
    for (const [key, n] of views.atlas.nodes) {
      const c = d.owners[key];
      n.d.change = !c ? null : c["+"] && !c["-"] ? "+" : c["-"] && !c["+"] && !c["~"] ? "-" : "~";
    }
    views.atlas.request();
    const touched = Object.keys(d.owners).length;
    $("t-recent").textContent = touched ? `Changed 24 h · ${fmt(touched)}` : "Changed 24 h";
  } catch { /* history is optional */ }
}
$("t-recent").addEventListener("click", () => { state.recentOn = !state.recentOn; store.set("recentOn", state.recentOn); pressed("t-recent", state.recentOn); loadRecent(); });
pressed("t-recent", state.recentOn);

// ---------- live ----------
const live = $("live"), liveText = $("live-text");
async function pulse() {
  if (document.visibilityState !== "visible") return;
  try {
    const p = await api("pulse");
    live.classList.remove("err"); live.classList.add("ok");
    const prev = state.pulse;
    state.pulse = p;
    liveText.textContent = p.run ? `live · scan ${ago(p.run.finished)}` : "live";
    if (!prev) return;
    if (p.graph !== prev.graph) {
      flash();
      window.dispatchEvent(new CustomEvent("rg:graph"));
      if (state.atlas) {
        const diff = await loadAtlas(true);
        if (diff && (diff.added.length || diff.removed.length || diff.edgesAdded || diff.edgesRemoved)) {
          feedPush("", `Store changed: +${diff.added.length} / −${diff.removed.length} atlas nodes, +${diff.edgesAdded} / −${diff.edgesRemoved} edges`);
          toast(`Graph updated: +${diff.added.length} −${diff.removed.length} nodes`, true);
        } else feedPush("muted", "Store re-indexed: no change in the atlas");
      }
      if (state.view === "overview") loadOverview();
      if (state.view === "paths" && pathsState.repo) loadReach(pathsState.repo, pathsState.pkg);
    }
    if (p.event && p.event !== prev.event) {
      const fresh = await api("changes", { after: prev.event || 0, limit: 50, snapshots: 0 }).catch(() => null);
      if (fresh && fresh.events.length) {
        window.dispatchEvent(new CustomEvent("rg:events", { detail: fresh.events }));
        const worst = fresh.events.reduce((w, e) => (SEV.indexOf(e.severity) < SEV.indexOf(w.severity) ? e : w));
        for (const e of fresh.events.slice(0, 6).reverse()) feedPush(e.severity === "info" ? "muted" : "", e.title);
        if (SEV.indexOf(worst.severity) <= 2) toast(`${worst.severity.toUpperCase()}: ${worst.title}${fresh.events.length > 1 ? ` (+${fresh.events.length - 1} more)` : ""}`, worst.severity === "medium");
        flash();
      }
      changes.newest = p.event;
      if (state.view === "changes") loadChanges(); else updateBadge();
      if (state.atlas) loadRecent();
    }
    if (p.run && (!prev.run || p.run.id !== prev.run.id)) {
      flash();
      const r = state.mapData || state.view === "network" ? await loadNetwork(true) : null;
      feedPush("net", r ? `Observe run #${p.run.id}: ${r.tally.up} up, ${r.tally["no-answer"]} no answer` : `Observe run #${p.run.id} finished`);
      if (state.view === "overview") loadOverview();
    }
  } catch (e) {
    live.classList.remove("ok"); live.classList.add("err"); liveText.textContent = "offline";
  }
}
function flash() { live.classList.add("flash"); setTimeout(() => live.classList.remove("flash"), 1600); }
live.addEventListener("click", () => { pulse(); toast("Live: the page polls /api/pulse every 5 s and redraws what changed.", true); });
setInterval(pulse, 5000);
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible") pulse(); });

// ---------- keys ----------
function toggleHelp(on) {
  const open = on === undefined ? $("help").hidden : on;
  $("help").hidden = !open;
  if (open) { sheets.last = document.activeElement; $("help-close").focus(); }
  else sheets.restore();
}
$("help-btn").addEventListener("click", () => toggleHelp(true));
$("help").addEventListener("click", (ev) => { if (ev.target === $("help")) { toggleHelp(false); sheets.restore(); } });
// j/k walk the Changes list; Enter takes the event's first action; s toggles its watch star.
function moveEvent(step) {
  const list = [...document.querySelectorAll("#ch-list .ev")];
  if (!list.length) return;
  const at = list.findIndex((x) => x.classList.contains("cur"));
  const next = list[Math.max(0, Math.min(list.length - 1, at < 0 ? 0 : at + step))];
  list.forEach((x) => x.classList.toggle("cur", x === next));
  next.scrollIntoView({ block: "nearest" });
}
document.addEventListener("keydown", (ev) => {
  const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
  if (ev.key === "/" && !typing) { ev.preventDefault(); q.focus(); q.select(); return; }
  if (ev.key === "Escape") { if (!$("help").hidden) toggleHelp(false); else if (!results.hidden) results.hidden = true; else closeInspector(); return; }
  if (typing || ev.metaKey || ev.ctrlKey || ev.altKey) return;
  if (ev.key === "?") { ev.preventDefault(); toggleHelp(); return; }
  if (state.view === "changes") {
    const cur = document.querySelector("#ch-list .ev.cur");
    if (ev.key === "j" || ev.key === "ArrowDown") { ev.preventDefault(); moveEvent(1); return; }
    if (ev.key === "k" || ev.key === "ArrowUp") { ev.preventDefault(); moveEvent(-1); return; }
    if (ev.key === "Enter" && cur) { const b = cur.querySelector(".act button:not(.st)"); if (b) { ev.preventDefault(); b.click(); } return; }
    if (ev.key === "s" && cur) { const b = cur.querySelector(".act button.st"); if (b) b.click(); return; }
  }
  const g = views[state.view];
  if (ev.key === "f" && g) g.fit();
  if (ev.key === " " && state.view === "atlas") { ev.preventDefault(); toggleFreeze(); }
  if (ev.key === "+" || ev.key === "=") g && g.zoomBy(1.3);
  if (ev.key === "-") g && g.zoomBy(1 / 1.3);
  const n = Number(ev.key); if (n >= 1 && n <= VIEW_ORDER.length) show(VIEW_ORDER[n - 1]);
});

// ---------- start ----------
// After every script has run (hub.js adds views), so the first show() finds them.
window.addEventListener("DOMContentLoaded", async () => {
  await loadScopes();
  const hashView = parseHash().view;
  if (hashView && hashView !== "main") openHash();
  else {
    await updateBadge();
    show(startView(!$("badge").hidden));
  }
  pulse();
  if (state.view !== "network") loadNetwork(false).then(() => {}); // warm the map for the feed and tiles
});
