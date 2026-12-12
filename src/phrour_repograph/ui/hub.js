// PhrourRepograph hub: the Brief (exposure radar and next steps), Review from the page, the
// command palette, the menu sheet, Guided and Expert modes, and the installable app.
// Loaded after app.js; uses its helpers (el, svg, $, fill, api, show, state, loaders, views).
// Store values reach the page through textContent and canvas fillText only.
"use strict";

// ---------- mode: guided (plain answers, next steps) or expert (every control) ----------
const mode = {
  get() { return store.get("mode", null); },
  set(m, remember = true) {
    if (remember) store.set("mode", m);
    document.body.dataset.mode = m;
    for (const b of document.querySelectorAll("[data-set-mode]")) b.setAttribute("aria-pressed", String(b.dataset.setMode === m));
    radar.request();
  },
};
document.body.dataset.mode = mode.get() || "guided";
function startView(hasNew) {
  if (mode.get() === "expert") return hasNew ? "changes" : "atlas";
  return "brief";
}

// ---------- Brief: one picture of exposure, then what to do about it ----------
// Rings: how close a package sits to an entry point. Centre = called from one.
const RINGS = [
  { label: "called from an entry point", match: ["endpoint-call", "entrypoint-call"], color: "#ff8a5c" },
  { label: "referenced or imported by one", match: ["endpoint-reference", "entrypoint-reference", "endpoint-import", "entrypoint-import"], color: "#f7b83d" },
  { label: "imported elsewhere", match: ["called", "imported"], color: "#9fb4b8" },
  { label: "tests only", match: ["test-only"], color: "#5d7f84" },
  { label: "declared, not imported", match: ["not-imported"], color: "#3e5155" },
];
// An evidence value this page does not know goes to the outer ring, never the centre.
function ringOf(evidence) { const i = RINGS.findIndex((r) => r.match.includes(evidence)); return i < 0 ? RINGS.length - 1 : i; }
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)");

const radar = (() => {
  const canvas = $("radar"), ctx = canvas.getContext("2d");
  let ripples = [], lit = null; // ripples: {sector, age}; lit: a repository the list points at
  let blips = [], sectors = [], w = 0, h = 0, dpr = 1, hover = null, hoverSector = null, raf = 0, last = 0, angle = -Math.PI / 2, dirty = true;
  // Room outside the rings for repository names: less on a narrow screen, where names are cut short.
  const margin = () => (w < 480 ? 34 : 78);
  const geom = () => ({ cx: w / 2, cy: h / 2, R: Math.max(40, Math.min(w, h) / 2 - margin()) });
  function resize() {
    const box = canvas.parentElement.getBoundingClientRect();
    dpr = window.devicePixelRatio || 1; w = box.width; h = box.height;
    canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
    canvas.style.width = w + "px"; canvas.style.height = h + "px";
    layout(); dirty = true;
  }
  function layout() {
    const { cx, cy, R } = geom();
    for (const b of blips) {
      const s = sectors[b.sector];
      const a = s.a0 + (s.a1 - s.a0) * (0.12 + 0.76 * b.u);
      const r = R * (0.14 + 0.86 * ((b.ring + 0.2 + 0.6 * b.v) / RINGS.length));
      b.a = a; b.x = cx + Math.cos(a) * r; b.y = cy + Math.sin(a) * r;
    }
  }
  function setData(rows) {
    // Sectors: repositories with packages, the most exposed first; width follows package count.
    const scored = rows.filter((r) => r.packages.length).map((r) => ({
      repo: r.repo, starts: r.starts, packages: r.packages,
      score: r.packages.reduce((s, p) => s + (4 - ringOf(p.evidence)) ** 2 + (p.advisories.length ? 40 : 0), 0),
    })).sort((a, b) => b.score - a.score);
    const total = scored.reduce((s, r) => s + Math.max(3, r.packages.length), 0) || 1;
    let a = -Math.PI / 2; sectors = []; blips = [];
    scored.forEach((r, i) => {
      const span = (Math.PI * 2 * Math.max(3, r.packages.length)) / total;
      sectors.push({ repo: r.repo, a0: a, a1: a + span, starts: r.starts, n: r.packages.length });
      for (const p of r.packages) {
        const hv = hash(r.repo + p.key);
        blips.push({ sector: i, repo: r.repo, p, ring: ringOf(p.evidence), u: (hv % 997) / 997, v: ((hv >> 10) % 991) / 991,
          size: 2.6 + Math.min(5, Math.log2(1 + p.uses + p.importers)), lit: 0 });
      }
      a += span;
    });
    layout(); dirty = true; request();
  }
  function blipColor(b) {
    if (b.p.advisories.length) return "#ff4d6d";
    return RINGS[b.ring].color;
  }
  function draw(t) {
    const dt = last ? Math.min(0.1, (t - last) / 1000) : 0; last = t;
    const moving = !reduceMotion.matches && document.visibilityState === "visible" && state.view === "brief" || ripples.length > 0;
    if (moving) angle += dt * (Math.PI * 2 / 7);
    const { cx, cy, R } = geom();
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    // Rings and their labels
    ctx.lineWidth = 1;
    for (let i = RINGS.length; i >= 1; i--) {
      const r = R * (0.14 + 0.86 * (i / RINGS.length));
      ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = i === 1 ? "rgba(255,138,92,0.35)" : "rgba(79,214,207,0.10)"; ctx.stroke();
    }
    // Sector spokes and repository names
    ctx.font = "11px " + getComputedStyle(document.body).getPropertyValue("--mono");
    ctx.textBaseline = "middle";
    for (const s of sectors) {
      ctx.beginPath(); ctx.moveTo(cx + Math.cos(s.a0) * R * 0.14, cy + Math.sin(s.a0) * R * 0.14);
      ctx.lineTo(cx + Math.cos(s.a0) * R, cy + Math.sin(s.a0) * R);
      ctx.strokeStyle = "rgba(79,214,207,0.08)"; ctx.stroke();
    }
    // Names: the hovered sector first, then the largest; a name too close to a drawn one is skipped.
    const order = sectors.map((s, i) => i).sort((a, b) => (b === hoverSector) - (a === hoverSector) || sectors[b].n - sectors[a].n);
    const drawn = [], gap = 15 / (R + 14), maxLen = w < 480 ? 11 : 22;
    for (const i of order) {
      const s = sectors[i], m = (s.a0 + s.a1) / 2;
      // Near the top and bottom a name runs along the circle, so it needs about 5 times the gap.
      const need = gap * (Math.abs(Math.cos(m)) < 0.45 ? 5 : 1);
      if (drawn.some((d) => Math.abs(Math.atan2(Math.sin(m - d), Math.cos(m - d))) < need)) continue;
      drawn.push(m);
      let name = shortRepo(s.repo).replace(/-[0-9a-f]{8}$/, "");
      if (name.length > maxLen) name = name.slice(0, maxLen - 1) + "…";
      const lx = cx + Math.cos(m) * (R + 12), ly = cy + Math.sin(m) * (R + 12);
      ctx.textAlign = Math.cos(m) > 0.25 ? "left" : Math.cos(m) < -0.25 ? "right" : "center";
      // Pull a name back inside the canvas: on a phone the side sectors reach past the edge.
      const tw = ctx.measureText(name).width, pad = 4;
      const left = ctx.textAlign === "left" ? Math.min(lx, w - tw - pad) : ctx.textAlign === "right" ? Math.max(lx, tw + pad) : Math.min(Math.max(lx, tw / 2 + pad), w - tw / 2 - pad);
      ctx.fillStyle = hoverSector === i ? "#e6ecec" : "#6f8285";
      ctx.fillText(name, left, ly);
    }
    // The sector the repository list points at
    const li = lit ? sectors.findIndex((s) => s.repo === lit) : -1;
    if (li >= 0) {
      const s = sectors[li];
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, s.a0, s.a1); ctx.closePath();
      ctx.fillStyle = "rgba(79,214,207,0.08)"; ctx.fill(); ctx.strokeStyle = "rgba(79,214,207,0.45)"; ctx.stroke();
    }
    // Ripples: a new event in a repository rings out from its sector
    ripples = ripples.filter((p) => (p.age += dt) < 2.4);
    for (const p of ripples) {
      const s = sectors[p.sector]; if (!s) continue;
      const k = p.age / 2.4;
      ctx.beginPath(); ctx.arc(cx, cy, R * (0.14 + 0.95 * k), s.a0, s.a1);
      ctx.strokeStyle = `rgba(${p.rgb},${(1 - k) * 0.9})`; ctx.lineWidth = 3 * (1 - k) + 1; ctx.stroke(); ctx.lineWidth = 1;
    }
    // The sweep: a fading wedge behind the beam
    if (!reduceMotion.matches) {
      const grad = ctx.createConicGradient ? ctx.createConicGradient(angle - 0.9, cx, cy) : null;
      if (grad) {
        grad.addColorStop(0, "rgba(79,214,207,0)"); grad.addColorStop(0.143, "rgba(79,214,207,0.16)"); grad.addColorStop(0.1431, "rgba(79,214,207,0)");
        ctx.beginPath(); ctx.moveTo(cx, cy); ctx.arc(cx, cy, R, angle - 0.9, angle); ctx.closePath(); ctx.fillStyle = grad; ctx.fill();
      }
      ctx.beginPath(); ctx.moveTo(cx, cy); ctx.lineTo(cx + Math.cos(angle) * R, cy + Math.sin(angle) * R);
      ctx.strokeStyle = "rgba(79,214,207,0.55)"; ctx.lineWidth = 1.2; ctx.stroke(); ctx.lineWidth = 1;
    }
    // Blips: lit when the beam passes, then they cool (a phosphor screen)
    const beam = ((angle % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
    for (const b of blips) {
      const ba = ((b.a % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
      const behind = (beam - ba + Math.PI * 2) % (Math.PI * 2);
      if (moving && behind < 0.08) b.lit = 1;
      b.lit = reduceMotion.matches ? 1 : Math.max(0, b.lit - dt * 0.35);
      const base = b.ring <= 1 || b.p.advisories.length ? 0.85 : 0.45;
      const alpha = Math.min(1, base + b.lit * 0.6);
      const col = blipColor(b);
      if ((b.ring === 0 || b.p.advisories.length) && b.lit > 0.05) {
        ctx.beginPath(); ctx.arc(b.x, b.y, b.size + 8 * b.lit, 0, Math.PI * 2);
        ctx.fillStyle = col + "33"; ctx.fill();
      }
      ctx.globalAlpha = alpha;
      ctx.beginPath(); ctx.arc(b.x, b.y, b === hover ? b.size + 2 : b.size, 0, Math.PI * 2);
      ctx.fillStyle = col; ctx.fill();
      ctx.globalAlpha = 1;
      if (b.p.advisories.length) { ctx.beginPath(); ctx.arc(b.x, b.y, b.size + 3.5, 0, Math.PI * 2); ctx.strokeStyle = "#ff4d6d"; ctx.stroke(); }
    }
    // Centre: the entry points
    const starts = sectors.reduce((s, x) => s + x.starts, 0);
    ctx.beginPath(); ctx.arc(cx, cy, R * 0.14, 0, Math.PI * 2);
    ctx.fillStyle = "rgba(255,138,92,0.10)"; ctx.fill(); ctx.strokeStyle = "rgba(255,138,92,0.5)"; ctx.stroke();
    ctx.textAlign = "center"; ctx.fillStyle = "#e6ecec";
    ctx.font = "600 " + Math.max(14, R * 0.09) + "px " + getComputedStyle(document.body).getPropertyValue("--sans");
    ctx.fillText(fmt(starts), cx, cy - 6);
    ctx.font = "10.5px " + getComputedStyle(document.body).getPropertyValue("--sans"); ctx.fillStyle = "#b9c6c8";
    ctx.fillText("entry points", cx, cy + 12);
    // Hover label
    if (hover) {
      const text = `${hover.p.name} · ${RINGS[hover.ring].label}${hover.p.advisories.length ? " · " + hover.p.advisories.length + " advisory" : ""}`;
      ctx.font = "12px " + getComputedStyle(document.body).getPropertyValue("--sans");
      const tw = ctx.measureText(text).width + 16, tx = Math.min(w - tw - 6, Math.max(6, hover.x + 12)), ty = Math.max(6, hover.y - 30);
      ctx.fillStyle = "rgba(16,23,26,0.95)"; ctx.strokeStyle = "#2c3e44";
      ctx.beginPath(); ctx.roundRect ? ctx.roundRect(tx, ty, tw, 24, 6) : ctx.rect(tx, ty, tw, 24); ctx.fill(); ctx.stroke();
      ctx.fillStyle = "#e6ecec"; ctx.textAlign = "left"; ctx.fillText(text, tx + 8, ty + 12);
    }
    dirty = false;
    raf = moving ? requestAnimationFrame(draw) : 0;
  }
  function request() { if (!raf) raf = requestAnimationFrame(draw); }
  function pick(ev) {
    const box = canvas.getBoundingClientRect(), x = ev.clientX - box.left, y = ev.clientY - box.top;
    const reach = ev.pointerType === "touch" ? 24 : 14; // a finger needs a larger target than a mouse
    let best = null, bd = reach * reach;
    for (const b of blips) { const d = (b.x - x) ** 2 + (b.y - y) ** 2; if (d < bd) { bd = d; best = b; } }
    if (best) return best;
    // Otherwise the sector under the pointer, for its label
    const { cx, cy, R } = geom(), r = Math.hypot(x - cx, y - cy);
    if (r > R + 30) return null;
    let a = Math.atan2(y - cy, x - cx); if (a < -Math.PI / 2) a += Math.PI * 2;
    const i = sectors.findIndex((s) => a >= s.a0 && a < s.a1);
    return i >= 0 ? { sector: i, sectorOnly: true } : null;
  }
  canvas.addEventListener("pointermove", (ev) => {
    const hit = pick(ev);
    const blip = hit && !hit.sectorOnly ? hit : null, sec = hit ? hit.sector : null;
    if (blip !== hover || sec !== hoverSector) { hover = blip; hoverSector = sec; request(); }
    canvas.style.cursor = hit ? "pointer" : "default";
  });
  canvas.addEventListener("pointerleave", () => { hover = null; hoverSector = null; request(); });
  canvas.addEventListener("click", (ev) => {
    const hit = pick(ev);
    if (hit && !hit.sectorOnly) openPackage(hit.repo, hit.p.key);
    else if (hit) { pathsState.want = { repo: sectors[hit.sector].repo, key: null }; show("paths"); }
  });
  new ResizeObserver(() => { resize(); request(); }).observe(canvas.parentElement);
  reduceMotion.addEventListener("change", request);
  document.addEventListener("visibilitychange", request);
  function ping(repo, severity) {
    const i = sectors.findIndex((s) => s.repo === repo);
    if (i < 0 || reduceMotion.matches) return;
    const rgb = { critical: "255,77,109", high: "255,138,92", medium: "247,184,61" }[severity] || "79,214,207";
    ripples.push({ sector: i, age: 0, rgb }); request();
  }
  function highlight(repo) { lit = repo; request(); }
  return { setData, request, resize, ping, highlight };
})();

function openPackage(repo, key) {
  pathsState.want = { repo, key };
  if (state.view === "paths") loadPaths(); else show("paths");
}

async function loadBrief() {
  radar.request();
  if (!mode.get()) $("mode-pick").hidden = false;
  let d, obs = null;
  try { [d, obs] = await Promise.all([api("posture"), api("observed").catch(() => null)]); } catch (e) {
    const v = $("brief-verdict");
    v.className = "verdict warn";
    fill(v, el("span", { class: "dot" }), el("div", {}, el("b", {}, "Could not read the store."),
      el("span", { class: "muted small" }, e.message),
      el("button", { type: "button", class: "tool", onclick: () => loadBrief() }, "Try again")));
    return;
  }
  state.posture = d;
  state.observed = obs;
  radar.setData(d.repos);
  renderBrief(d, obs);
}
loaders.brief = loadBrief;

function renderBrief(d, obs) {
  const pk = d.repos.flatMap((r) => r.packages.map((p) => ({ ...p, repo: r.repo })));
  const called = pk.filter((p) => ringOf(p.evidence) === 0);
  const near = pk.filter((p) => ringOf(p.evidence) === 1);
  const flagged = pk.filter((p) => p.advisories.length);
  const flaggedNear = flagged.filter((p) => ringOf(p.evidence) <= 1);
  const ev = d.events_24h, loud = ev.critical + ev.high;
  const starts = d.repos.reduce((s, r) => s + r.starts, 0);

  // The verdict: the single most useful sentence, coloured by how bad it is.
  let tone = "ok", line = "No package is called from an entry point.";
  if (flaggedNear.length) { tone = "crit"; line = `${flaggedNear.length} package${flaggedNear.length > 1 ? "s" : ""} with a known advisory ${flaggedNear.length > 1 ? "are" : "is"} reachable from an entry point.`; }
  else if (loud) { tone = "high"; line = `${loud} high or critical change${loud > 1 ? "s" : ""} in the last 24 hours.`; }
  else if (called.length) { tone = "warn"; line = `${called.length} package${called.length > 1 ? "s are" : " is"} called from an entry point. No known advisory on ${called.length > 1 ? "them" : "it"}.`; }
  const v = $("brief-verdict");
  v.className = "verdict " + tone;
  fill(v, el("span", { class: "dot" }), el("div", {}, el("b", {}, line),
    el("span", { class: "muted small" }, `${fmt(d.repos.length)} repositories · ${fmt(starts)} entry points · ${fmt(pk.length)} packages · updated ${clock()}`)));

  const card = (title, big, sub, color, action, label) => el("article", { class: "card", css: { "--c": color } },
    el("h2", {}, title), el("b", { class: "big" }, big), el("p", { class: "muted small" }, sub),
    action ? el("button", { type: "button", class: "tool", onclick: action }, label) : null);
  const top = called[0] || near[0];
  const seenHosts = obs && obs.hosts ? obs.hosts : 0;
  const seenWhen = obs && obs.observed_at && (obs.observed_at.newest || obs.observed_at.oldest);
  const observedCard = el("article", { class: "card", css: { "--c": "#6ea8ff" } },
    el("h2", {}, "Observed network"),
    el("b", { class: "big" }, obs ? fmt(seenHosts) : "–"),
    el("p", { class: "muted small" }, seenHosts
      ? `${fmt(obs.services)} services · ${fmt(obs.ai_services)} AI services` + (seenWhen ? ` · updated ${seenWhen}` : "")
      : "No Photophore import yet."),
    mode.get() === "expert" ? null : el("p", { class: "muted small" }, "Photophore scanned these hosts; our own observe probes did not."),
    seenHosts ? null : el("p", { class: "muted small" }, "Import one with ", el("code", {}, "phrour-repograph import-observed FILE"), "."),
    el("button", { type: "button", class: "tool", onclick: () => show("network"),
      "aria-label": "Go: open the Network view" }, "Go"));
  fill($("brief-cards"),
    card("Reachable from an entry point", fmt(called.length + near.length),
      called.length ? `${called.slice(0, 3).map((p) => p.name).join(", ")}${called.length > 3 ? " and more" : ""} ${called.length > 1 ? "are" : "is"} called from a handler.` : "Nothing is called from a handler.",
      "#ff8a5c", top ? () => openPackage(top.repo, top.key) : null, top ? `Path to ${top.name}` : null),
    card("Known advisories", fmt(flagged.length),
      flagged.length ? `${flaggedNear.length} of them near an entry point.` : "Import findings with import-findings to fill this in.",
      flagged.length ? "#ff4d6d" : "#5d6d70", flagged.length ? () => openPackage(flagged[0].repo, flagged[0].key) : null, flagged.length ? "Open the worst one" : null),
    card("Network", d.hosts.total ? `${fmt(d.hosts.up)}/${fmt(d.hosts.total)}` : "–",
      d.hosts.total ? (d.hosts.down ? `Down: ${d.hosts.down_names.slice(0, 3).join(", ")}${d.hosts.down > 3 ? "…" : ""}` : "Every host answers.") : "No observe run yet.",
      d.hosts.down ? "#f7b83d" : "#5fd38d", () => show("network"), "Open the ping map"),
    observedCard,
    card("Last 24 hours", fmt(Object.values(ev).reduce((a, b) => a + b, 0)),
      loud ? `${ev.critical} critical, ${ev.high} high.` : "No high or critical change.",
      loud ? "#ff8a5c" : "#6ea8ff", () => show("changes"), "See what changed"));

  // Next steps: concrete, each one a button.
  const steps = [];
  for (const p of flaggedNear.slice(0, 2)) steps.push([`Check ${p.name} in ${shortRepo(p.repo)}: ${p.advisories[0]} and reachable from an entry point.`, () => openPackage(p.repo, p.key)]);
  for (const p of called.slice(0, 3)) steps.push([`Read the call chain from an entry point to ${p.name} (${shortRepo(p.repo)}).`, () => openPackage(p.repo, p.key)]);
  if (loud) steps.push([`Triage ${loud} high or critical change${loud > 1 ? "s" : ""}.`, () => show("changes")]);
  if (d.hosts.down) steps.push([`${d.hosts.down} host${d.hosts.down > 1 ? "s are" : " is"} down. Confirm it is planned.`, () => show("network")]);
  steps.push(["Review a branch before you merge it.", () => show("review")]);
  fill($("brief-steps"), steps.slice(0, 5).map(([t, f], i) => el("li", {},
    el("span", { class: "n" }, String(i + 1)), el("span", {}, t), el("button", { type: "button", class: "tool", onclick: f, "aria-label": "Go: " + t }, "Go"))));
  // Repositories ranked by exposure: the radar in a form a keyboard and a screen reader can use.
  const ranked = d.repos.filter((r) => r.packages.length).map((r) => {
    const rings = RINGS.map((_, i) => r.packages.filter((p) => ringOf(p.evidence) === i).length);
    return { r, rings, adv: r.packages.filter((p) => p.advisories.length).length,
      score: rings[0] * 100 + rings[1] * 10 + rings[2] + r.packages.filter((p) => p.advisories.length).length * 1000 };
  }).sort((a, b) => b.score - a.score);
  const most = Math.max(1, ...ranked.map((x) => x.r.packages.length));
  fill($("brief-repos"), ranked.slice(0, mode.get() === "expert" ? 40 : 8).map(({ r, rings, adv }) => {
    const bar = el("span", { class: "rb", "aria-hidden": "true" }, rings.map((n, i) => n ? el("i", { css: { "--c": RINGS[i].color, "--w": (100 * n / most) + "%" } }) : null));
    const sum = rings[0] ? `${rings[0]} called from an entry point` : rings[1] ? `${rings[1]} near an entry point` : "nothing near an entry point";
    return el("li", {}, el("button", { type: "button", class: "repo-row",
      onpointerenter: () => radar.highlight(r.repo), onpointerleave: () => radar.highlight(null),
      onfocus: () => radar.highlight(r.repo), onblur: () => radar.highlight(null),
      onclick: () => { pathsState.want = { repo: r.repo, key: null }; show("paths"); },
      "aria-label": `${shortRepo(r.repo)}: ${r.packages.length} packages, ${sum}${adv ? ", " + adv + " with advisories" : ""}. Open its attack paths.` },
    el("span", { class: "nm" }, shortRepo(r.repo).replace(/-[0-9a-f]{8}$/, "")),
    el("span", { class: "muted small" }, `${r.starts} entry · ${r.packages.length} pkg`),
    bar,
    el("span", { class: "sm " + (rings[0] || adv ? "hot" : "") }, adv ? `${adv} advisory` : sum)));
  }));
  // The legend doubles as a count per ring.
  const perRing = RINGS.map((_, i) => pk.filter((p) => ringOf(p.evidence) === i).length);
  fill($("radar-legend"), RINGS.map((r, i) => el("span", {}, el("i", { bg: r.color }), `${r.label} `, el("b", {}, fmt(perRing[i])))),
    el("span", {}, el("i", { class: "ring" }), "known advisory"));
}

// ---------- Review: the PR check, from the page ----------
const reviewState = { refs: null, polling: 0, last: null, run: 0 };
async function loadReviewView() {
  const sel = $("rv-repo");
  if (!sel.options.length) {
    if (!state.stats) await loadScopes();
    const repos = Object.entries(state.stats.repos || {}).filter(([r]) => r).sort((a, b) => (b[1].files || 0) - (a[1].files || 0)).map(([r]) => r);
    fill(sel, repos.map((r) => el("option", { value: r }, shortRepo(r))));
    sel.value = store.get("rvRepo", state.scope || repos[0] || "");
    if (!sel.value) sel.value = repos[0] || "";
    await loadRefs();
  }
}
loaders.review = loadReviewView;
async function loadRefs() {
  const repo = $("rv-repo").value;
  store.set("rvRepo", repo);
  const base = $("rv-base"), head = $("rv-head");
  fill(base, el("option", {}, "loading…")); fill(head, el("option", {}, "loading…"));
  $("rv-run").disabled = true;
  try {
    const r = await api("refs", { repo });
    reviewState.refs = r;
    const opts = (pick) => r.refs.map((x) => el("option", { value: x.name, title: x.subject, selected: x.name === pick }, `${x.name} · ${ago(x.date)}`));
    fill(base, opts(r.default || (r.refs[0] || {}).name));
    const firstOther = r.refs.find((x) => x.name !== r.default && !x.name.startsWith("origin/"));
    fill(head, opts(r.current && r.current !== r.default ? r.current : (firstOther || r.refs[0] || {}).name));
    $("rv-run").disabled = !r.refs.length;
    $("rv-note").textContent = r.refs.length ? `${r.refs.length} branches · checked out: ${r.current || "(detached)"}` : "No branches found.";
  } catch (e) {
    fill(base); fill(head);
    $("rv-note").textContent = e.message;
  }
}
$("rv-repo").addEventListener("change", loadRefs);
$("rv-swap").addEventListener("click", () => { const b = $("rv-base").value; $("rv-base").value = $("rv-head").value; $("rv-head").value = b; });
for (const b of document.querySelectorAll("#rv-mode button")) b.addEventListener("click", () => {
  for (const x of document.querySelectorAll("#rv-mode button")) {
    x.classList.toggle("on", x === b);
    x.setAttribute("aria-pressed", String(x === b));
  }
});
$("rv-form").addEventListener("submit", (ev) => { ev.preventDefault(); runReview(false); });
async function runReview(rerun) {
  const params = { repo: $("rv-repo").value, base: $("rv-base").value, head: $("rv-head").value,
    mode: document.querySelector("#rv-mode button.on").dataset.mode, rerun: rerun ? 1 : "" };
  if (params.base === params.head) { toast("Pick two different branches.", true); return; }
  const out = $("rv-out");
  const started = Date.now(), run = ++reviewState.run; // a reply from an older run is dropped
  $("rv-run").disabled = true;
  fill(out, el("div", { class: "rv-progress" }, el("div", { class: "scan" }), el("b", { id: "rv-state" }, "Starting…"),
    el("p", { class: "muted small" }, "Indexing both commits in a temporary folder. The work tree and the graph stay as they are.")));
  clearInterval(reviewState.polling);
  const tick = async () => {
    if (tick.busy) return; // one poll in flight at a time
    tick.busy = true;
    let d;
    try { d = await api("review", params); } catch (e) {
      tick.busy = false;
      if (run !== reviewState.run) return;
      clearInterval(reviewState.polling); $("rv-run").disabled = false; fill(out, el("p", { class: "err" }, e.message)); return;
    }
    tick.busy = false;
    if (run !== reviewState.run) return;
    params.rerun = "";
    const s = $("rv-state");
    if (s) s.textContent = `${d.state === "queued" ? "Waiting for another review" : "Indexing"} · ${((Date.now() - started) / 1000).toFixed(0)} s`;
    if (d.state === "done" || d.state === "error") {
      clearInterval(reviewState.polling); $("rv-run").disabled = false;
      if (d.state === "error") fill(out, el("p", { class: "err" }, d.error));
      else { reviewState.last = d; renderReview(d); }
    }
  };
  await tick();
  if ($("rv-run").disabled) reviewState.polling = setInterval(tick, 1000);
}
function renderReview(d) {
  const r = d.result, worst = r.worst || "none";
  const tone = { critical: "crit", high: "high", medium: "warn", low: "ok", none: "ok" }[worst];
  const verdict = worst === "none" ? "No security-relevant change." : `Worst: ${worst}. ${r.events.filter((e) => e.severity !== "info").length} security event(s).`;
  const testFiles = new Map();
  for (const t of r.tests) testFiles.set(t.path, (testFiles.get(t.path) || 0) + 1);
  const pytest = "pytest " + [...testFiles.keys()].slice(0, 30).join(" ");
  const risk = r.risk || {};
  fill($("rv-out"),
    el("div", { class: "verdict " + tone }, el("span", { class: "dot" }), el("div", {}, el("b", {}, verdict),
      el("span", { class: "muted small mono" }, `${r.base_sha.slice(0, 10)}..${r.head_sha.slice(0, 10)} · ${(r.ms / 1000).toFixed(1)} s${r.cached ? " · base from cache" : ""}`))),
    el("div", { class: "rv-stats" },
      [["files changed", r.changed_files.length], ["nodes in the blast radius", r.affected], ["security nodes in reach", r.security.length], ["tests reach the change", r.tests.length]]
        .map(([k, n]) => el("div", {}, el("b", {}, fmt(n)), el("span", { class: "muted small" }, k)))),
    el("div", { class: "row" },
      el("button", { type: "button", class: "primary", onclick: async () => { await navigator.clipboard.writeText(d.markdown); toast("PR comment copied as Markdown.", true); } }, "Copy PR comment"),
      el("button", { type: "button", class: "tool", onclick: () => runReview(true) }, "Run again"),
      testFiles.size ? el("button", { type: "button", class: "tool", onclick: async () => { await navigator.clipboard.writeText(pytest); toast("pytest command copied.", true); } }, "Copy pytest command") : null),
    risk.level ? el("div", { class: "risk " + risk.level, role: "status" }, el("span", { class: "dot" }),
      el("div", {}, el("b", {}, `Risk: ${risk.level}`), el("span", { class: "muted small" }, " — " + (risk.reason || "")))) : null,
    r.blockers && r.blockers.length ? [el("h2", {}, `Before you merge · ${r.blockers.length}`),
      el("ul", { class: "rv-list small" }, r.blockers.map((b) => el("li", {}, b.text)))] : null,
    el("h2", {}, "Events"),
    el("ol", { class: "events" }, r.events.map((e) => el("li", { class: "ev", css: { "--c": SEV_COLOR[e.severity] } },
      el("span", { class: "sev-dot" }), el("div", {}, el("div", { class: "tt" }, e.title), el("div", { class: "muted small" }, `${e.severity} · ${e.type}`))))),
    r.security.length ? [el("h2", {}, "Security nodes in reach"),
      el("ul", { class: "rv-list" }, r.security.map((s) => el("li", {}, el("button", { type: "button", class: "linkish", onclick: () => openInspector(s.key, "review") }, s.name || s.key),
        el("span", { class: "muted small" }, ` ${s.kind || ""}${s.depth != null ? " · " + s.depth + " hop(s)" : ""}`))))] : null,
    el("h2", {}, "Changed files"),
    el("ul", { class: "rv-list mono small" }, r.changed_files.slice(0, 60).map((f) => el("li", {}, f))),
    testFiles.size ? [el("h2", {}, `Tests to run: ${r.tests.length} in ${testFiles.size} file(s)`),
      el("ul", { class: "rv-list mono small" }, [...testFiles].slice(0, 40).map(([f, n]) => el("li", {}, `${f} `, el("span", { class: "muted" }, `· ${n}`))))] : null,
    r.unknowns.length ? [el("h2", {}, "Limits"), el("ul", { class: "rv-list small muted" }, r.unknowns.map((u) => el("li", {}, u)))] : null);
}

// ---------- command palette: every view, action and node from one box ----------
const palette = { items: [], at: 0, timer: 0 };
function actions() {
  const list = [
    ...VIEW_ORDER.map((v, i) => ({ group: "Go to", label: $(v).dataset.title || v, hint: String(i + 1), run: () => show(v) })),
    { group: "Do", label: "Review a branch", run: () => show("review") },
    { group: "Do", label: "Copy the change digest", run: () => { show("changes"); setTimeout(() => $("ch-digest").click(), 400); } },
    { group: "Do", label: "Mark all changes seen", run: () => { show("changes"); setTimeout(() => $("ch-seen").click(), 400); } },
    { group: "Do", label: "Files from the last change: blast radius", run: () => { show("impact"); setTimeout(() => $("impact-last").click(), 500); } },
    { group: "Mode", label: document.body.dataset.mode === "expert" ? "Switch to Guided mode" : "Switch to Expert mode",
      run: () => { mode.set(document.body.dataset.mode === "expert" ? "guided" : "expert"); $("mode-pick").hidden = true; } },
    { group: "Do", label: "Keyboard shortcuts", hint: "?", run: () => toggleHelp(true) },
  ];
  if (install.prompt) list.push({ group: "Do", label: "Install as an app", run: () => install.run() });
  for (const r of Object.keys((state.stats || {}).repos || {}).filter(Boolean)) list.push({ group: "Scope", label: "Scope to " + shortRepo(r), run: () => setScope(r) });
  list.push({ group: "Scope", label: "All repositories", run: () => setScope("") });
  return list;
}
function setScope(r) { const s = $("scope"); s.value = r; s.dispatchEvent(new Event("change")); syncMenuScope(); }
function openPalette() {
  sheets.last = document.activeElement;
  $("palette").hidden = false; $("pal-q").value = ""; renderPalette(""); $("pal-q").focus();
}
function closePalette() { $("palette").hidden = true; }
function score(label, q) {
  const l = label.toLowerCase(); if (!q) return 1;
  if (l.startsWith(q)) return 3; if (l.includes(q)) return 2;
  let i = 0; for (const c of l) if (c === q[i]) i++; return i === q.length ? 1 : 0;
}
async function renderPalette(text) {
  const q = text.trim().toLowerCase();
  let items = actions().map((a) => ({ ...a, s: score(a.label, q) })).filter((a) => a.s).sort((a, b) => b.s - a.s).slice(0, q ? 8 : 14);
  palette.items = items; palette.at = 0; drawPalette();
  clearTimeout(palette.timer);
  if (q.length >= 2) palette.timer = setTimeout(async () => {
    try {
      const d = await api("search", { q: text.trim(), mode: "text", limit: 8, repo: state.scope });
      if ($("pal-q").value.trim().toLowerCase() !== q) return;
      palette.items = items.concat(d.results.map((n) => ({ group: "Nodes", label: n.name, hint: kindOf(n.kind).label, sub: n.path,
        run: () => { show("atlas"); revealInAtlas(n.key); } })));
      drawPalette();
    } catch { /* the actions still work */ }
  }, 140);
}
function drawPalette() {
  let group = null;
  fill($("pal-list"), palette.items.map((a, i) => {
    const head = a.group !== group ? el("li", { class: "pal-group", role: "presentation" }, (group = a.group)) : null;
    return [head, el("li", { role: "option", id: "pal-" + i, "aria-selected": String(i === palette.at), onclick: () => { closePalette(); a.run(); },
      onpointermove: () => { if (palette.at !== i) { palette.at = i; drawPalette(); } } },
    el("span", {}, a.label, a.sub ? el("small", {}, a.sub) : null), a.hint ? el("kbd", {}, a.hint) : null)];
  }));
  $("pal-q").setAttribute("aria-activedescendant", "pal-" + palette.at);
  const cur = $("pal-" + palette.at); cur && cur.scrollIntoView({ block: "nearest" });
}
$("pal-q").addEventListener("input", (ev) => renderPalette(ev.target.value));
$("pal-q").addEventListener("keydown", (ev) => {
  if (ev.key === "ArrowDown") { ev.preventDefault(); palette.at = Math.max(0, Math.min(palette.items.length - 1, palette.at + 1)); drawPalette(); }
  else if (ev.key === "ArrowUp") { ev.preventDefault(); palette.at = Math.max(0, palette.at - 1); drawPalette(); }
  else if (ev.key === "Enter") { ev.preventDefault(); const a = palette.items[palette.at]; if (a) { closePalette(); a.run(); } }
  else if (ev.key === "Escape") { ev.preventDefault(); ev.stopPropagation(); closePalette(); }
});
$("palette").addEventListener("click", (ev) => { if (ev.target === $("palette")) { closePalette(); sheets.restore(); } });
$("pal-btn").addEventListener("click", openPalette);
document.addEventListener("keydown", (ev) => {
  if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); $("palette").hidden ? openPalette() : closePalette(); }
}, true);

// ---------- menu sheet: scope, mode, install, help (and the only scope control on a phone) ----------
function syncMenuScope() {
  const src = $("scope"), dst = $("menu-scope");
  if (dst.options.length !== src.options.length) fill(dst, [...src.options].map((o) => el("option", { value: o.value }, o.textContent)));
  dst.value = src.value;
}
function openMenu() { sheets.last = document.activeElement; syncMenuScope(); $("menu").hidden = false; $("menu-btn").setAttribute("aria-expanded", "true"); $("menu").querySelector("select").focus(); }
function closeMenu() { $("menu").hidden = true; $("menu-btn").setAttribute("aria-expanded", "false"); }
$("menu-btn").addEventListener("click", () => ($("menu").hidden ? openMenu() : closeMenu()));
$("menu").addEventListener("click", (ev) => { if (ev.target === $("menu")) { closeMenu(); sheets.restore(); } });
$("menu-scope").addEventListener("change", (ev) => setScope(ev.target.value));
for (const b of document.querySelectorAll("[data-set-mode]")) b.addEventListener("click", () => {
  mode.set(b.dataset.setMode); $("mode-pick").hidden = true;
  toast(b.dataset.setMode === "expert" ? "Expert mode: every control, raw keys, Ctrl+K for everything." : "Guided mode: plain answers and next steps.", true);
});
$("menu-help").addEventListener("click", () => { closeMenu(); toggleHelp(true); });
$("menu-palette").addEventListener("click", () => { closeMenu(); openPalette(); });
mode.set(document.body.dataset.mode, false); // show it; only a choice is remembered

// ---------- installable app ----------
const install = {
  prompt: null,
  ios: /iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1),
  installed: matchMedia("(display-mode: standalone)").matches || navigator.standalone === true,
  async run() {
    if (this.installed) { toast("Repograph is already installed.", true); return; }
    if (this.prompt) {
      this.prompt.prompt();
      const choice = await this.prompt.userChoice.catch(() => null);
      this.prompt = null; this.label();
      if (choice && choice.outcome === "accepted") toast("Installed. Open Repograph from your apps.", true);
      return;
    }
    // iOS never fires beforeinstallprompt; give the two taps that work there.
    toast(this.ios ? "Tap Share in Safari, then Add to Home Screen." : "Open the browser menu, then Install app.", true);
  },
  label() {
    const b = $("menu-install"), hint = $("menu-install-hint");
    b.textContent = this.installed ? "Installed as an app" : this.prompt ? "Install as an app" : this.ios ? "Add to Home Screen" : "Install as an app";
    b.disabled = this.installed;
    hint.textContent = this.installed ? "" : this.ios ? "Safari: Share, then Add to Home Screen." : this.prompt ? "" : "Browser menu, then Install app.";
  },
};
window.addEventListener("beforeinstallprompt", (ev) => { ev.preventDefault(); install.prompt = ev; install.label(); });
window.addEventListener("appinstalled", () => { install.installed = true; install.prompt = null; install.label(); });
install.label();
$("menu-install").addEventListener("click", () => { closeMenu(); install.run(); });
$("help-close").addEventListener("click", () => { toggleHelp(false); sheets.restore(); });
if ("serviceWorker" in navigator && (location.protocol === "https:" || location.hostname === "127.0.0.1" || location.hostname === "localhost")) {
  navigator.serviceWorker.register("/sw.js").catch(() => { /* the page works without it */ });
}
// Offline: the service worker marks saved answers; the live button says so.
window.addEventListener("offline", () => { $("live").classList.add("err"); $("live-text").textContent = "offline"; });
window.addEventListener("online", () => pulse());
// ---------- sheets: palette, menu and help trap focus and close from anywhere ----------
const FOCUSABLE = 'a[href], button:not([disabled]), input, select, textarea, [tabindex]:not([tabindex="-1"])';
const sheets = {
  get open() { return [["help", $("help")], ["menu", $("menu")], ["palette", $("palette")]].filter(([, n]) => !n.hidden).map(([k]) => k); },
  last: null,
  focusables(node) { return [...node.querySelectorAll(FOCUSABLE)].filter((e) => e.offsetParent !== null || e === document.activeElement); },
  restore() { if (sheets.last && document.contains(sheets.last)) { try { sheets.last.focus(); } catch { /* gone */ } } sheets.last = null; },
  close(kind) {
    if (kind === "palette") closePalette();
    else if (kind === "menu") closeMenu();
    else toggleHelp(false);
  },
};
document.addEventListener("keydown", (ev) => {
  const open = sheets.open;
  if (!open.length) return;
  const top = open[open.length - 1], node = $({ palette: "palette", menu: "menu", help: "help" }[top]);
  if (ev.key === "Escape") { ev.preventDefault(); ev.stopPropagation(); sheets.close(top); sheets.restore(); return; }
  if (ev.key !== "Tab") return;
  const items = sheets.focusables(node);
  if (!items.length) { ev.preventDefault(); return; }
  const first = items[0], last = items[items.length - 1], at = document.activeElement;
  if (ev.shiftKey && (at === first || !node.contains(at))) { ev.preventDefault(); last.focus(); }
  else if (!ev.shiftKey && (at === last || !node.contains(at))) { ev.preventDefault(); first.focus(); }
}, true);

// A toast never blocks a control for long: a tap dismisses it.
$("toast").addEventListener("click", () => { $("toast").hidden = true; });

// Live: the Brief follows the store. A new event rings out from its repository's sector.
window.addEventListener("rg:events", (ev) => {
  for (const e of ev.detail.slice(0, 8)) radar.ping(e.repo, e.severity);
  if (state.view === "brief") loadBrief();
});
window.addEventListener("rg:graph", () => { if (state.view === "brief") loadBrief(); });

// Guided mode: one sentence on top of each view that says what it answers. Closed hints stay closed.
const HINTS = {
  changes: "What moved since you last looked: new endpoints, packages that came closer to an entry point, new advisories and hosts that stopped answering. Star anything to follow it.",
  atlas: "Every repository and its modules as one map. Drag to move, scroll to zoom, select a node for its details. Rings mark what changed in the last 24 hours.",
  review: null,
  paths: "How attacker input could reach a third-party package: from an entry point, through your functions, to the package. Pick a package on the left.",
  impact: "What a change can break: give the files, and the graph shows what depends on them and which tests to run.",
  network: "Which hosts and ports answer right now, from the observe probe. Red means no answer.",
  overview: "The size of the graph and what is in it, repository by repository.",
};
function addHints() {
  const closed = new Set(store.get("hintsClosed", []));
  for (const [view, text] of Object.entries(HINTS)) {
    if (!text || closed.has(view)) continue;
    const host = document.querySelector(`#${view} .side-head, #${view} .page`);
    const hint = el("p", { class: "hint g-only", role: "note" }, el("span", {}, text),
      el("button", { type: "button", class: "x", "aria-label": "Close this hint", onclick: () => {
        hint.remove(); closed.add(view); store.set("hintsClosed", [...closed]);
      } }, "×"));
    if (host) host.prepend(hint);
    else if (view === "atlas") { hint.classList.add("floating"); $("atlas").append(hint); }
  }
}
addHints();
