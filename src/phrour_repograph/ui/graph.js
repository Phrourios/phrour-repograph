// PhrourRepograph graph engine: a canvas force graph with no dependencies.
// Barnes-Hut repulsion, weighted springs, optional per-node targets (rings, columns),
// pan / zoom / pinch / drag, focus and path highlight, live merge with spawn and fade,
// and packet pulses along edges. Labels go through fillText only: no store text becomes HTML.
"use strict";

(function (global) {
  const TAU = Math.PI * 2;

  function hash(s) {
    let h = 2166136261;
    for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
    return h >>> 0;
  }
  function unit(s, salt) { return (hash(salt + s) & 0xffffff) / 0xffffff; }
  const edgeId = (e) => e.src + "\u0000" + e.dst + "\u0000" + e.kind;

  // ---------- Barnes-Hut quadtree ----------
  function quad(x, y, s) { return { x, y, s, m: 0, cx: 0, cy: 0, b: null, c: null }; }
  function insert(q, n, depth) {
    const m = n.mass;
    q.cx = (q.cx * q.m + n.x * m) / (q.m + m);
    q.cy = (q.cy * q.m + n.y * m) / (q.m + m);
    q.m += m;
    if (!q.c && !q.b) { q.b = n; return; }
    if (depth > 48) return; // coincident points: mass counted, body dropped
    if (!q.c) { q.c = [null, null, null, null]; const old = q.b; q.b = null; place(q, old, depth); }
    place(q, n, depth);
  }
  function place(q, n, depth) {
    const h = q.s / 2;
    const i = (n.x >= q.x + h ? 1 : 0) + (n.y >= q.y + h ? 2 : 0);
    if (!q.c[i]) q.c[i] = quad(q.x + (i & 1 ? h : 0), q.y + (i & 2 ? h : 0), h);
    insert(q.c[i], n, depth + 1);
  }
  function repel(q, n, k, theta2) {
    if (!q || q.m === 0) return;
    const dx = q.cx - n.x, dy = q.cy - n.y;
    let d2 = dx * dx + dy * dy;
    if (!q.c || (q.s * q.s) / theta2 < d2) {
      if (q.b === n && !q.c) return;
      if (d2 < 36) d2 = 36;
      const f = (k * q.m) / d2;
      n.vx -= dx * f; n.vy -= dy * f;
      return;
    }
    for (const c of q.c) if (c) repel(c, n, k, theta2);
  }

  const CHANGE_COLOR = { "+": "#5fd38d", "~": "#f7b83d", "-": "#ff6b6b" };
  function star(ctx, x, y, r) {
    for (let i = 0; i < 10; i++) {
      const rr = i % 2 ? r * 0.45 : r, a = -Math.PI / 2 + i * Math.PI / 5;
      if (i) ctx.lineTo(x + Math.cos(a) * rr, y + Math.sin(a) * rr); else ctx.moveTo(x + Math.cos(a) * rr, y + Math.sin(a) * rr);
    }
    ctx.closePath();
  }
  const SHAPES = {
    circle(ctx, x, y, r) { ctx.arc(x, y, r, 0, TAU); },
    diamond(ctx, x, y, r) { r *= 1.25; ctx.moveTo(x, y - r); ctx.lineTo(x + r, y); ctx.lineTo(x, y + r); ctx.lineTo(x - r, y); ctx.closePath(); },
    square(ctx, x, y, r) { r *= 0.9; ctx.rect(x - r, y - r, 2 * r, 2 * r); },
    triangle(ctx, x, y, r) { r *= 1.3; ctx.moveTo(x, y - r); ctx.lineTo(x + r * 0.87, y + r * 0.5); ctx.lineTo(x - r * 0.87, y + r * 0.5); ctx.closePath(); },
    hexagon(ctx, x, y, r) { for (let i = 0; i < 6; i++) { const a = Math.PI / 6 + i * Math.PI / 3; ctx[i ? "lineTo" : "moveTo"](x + r * Math.cos(a), y + r * Math.sin(a)); } ctx.closePath(); },
    octagon(ctx, x, y, r) { for (let i = 0; i < 8; i++) { const a = Math.PI / 8 + i * Math.PI / 4; ctx[i ? "lineTo" : "moveTo"](x + r * Math.cos(a), y + r * Math.sin(a)); } ctx.closePath(); },
  };

  class GraphView {
    constructor(canvas, opts) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.o = Object.assign({
        nodeColor: () => "#9fb4b8", edgeColor: () => "rgba(143,163,167,0.4)", radius: () => 5,
        shape: () => "circle", label: (n) => n.name || n.key, alwaysLabel: () => false,
        linkDistance: () => 60, linkStrength: () => 1, charge: -140, gravity: 0.02,
        target: null, seed: null, onSelect: () => {}, onHover: () => {}, onDouble: () => {},
        onBackground: () => {}, empty: "Nothing to draw yet.", bottomInset: 0, topInset: 56, backdrop: null,
      }, opts || {});
      this.nodes = new Map();
      this.edges = [];
      this.edgeById = new Map();
      this.adj = new Map();
      this.cam = { x: 0, y: 0, k: 1 };
      this.camTo = null;
      this.alpha = 0;
      this.frozen = false;
      this.selected = null;
      this.hover = null;
      this.focus = null; // {nodes:Set, edges:Set}
      this.edgeFilter = null;
      this.nodeFilter = null;
      this.pulses = [];
      this.labelsOn = true;
      this.cover = { right: 0, bottom: 0 }; // screen px hidden by panels over the canvas
      this.running = false;
      this.dpr = 1;
      this.W = 0; this.H = 0;
      this.time = 0;
      this._bind();
      this.resize();
    }

    // ---------- data ----------
    setData(data, opt) {
      opt = opt || {};
      const now = performance.now();
      const keep = new Set();
      const added = [], removed = [];
      for (const raw of data.nodes) {
        keep.add(raw.key);
        let n = this.nodes.get(raw.key);
        if (n && !n.dying) { Object.assign(n.d, raw); continue; }
        if (n && n.dying) { n.dying = 0; n.d = raw; continue; }
        n = { key: raw.key, d: raw, x: NaN, y: NaN, vx: 0, vy: 0, fx: null, fy: null, born: opt.quiet ? 0 : now, dying: 0, mass: 1 };
        this.nodes.set(raw.key, n);
        added.push(raw.key);
      }
      if (!opt.merge) {
        for (const [key, n] of this.nodes) if (!keep.has(key) && !n.dying) { n.dying = now; removed.push(key); }
      }
      const edges = opt.merge ? new Map(this.edgeById) : new Map();
      for (const e of data.edges) if (this.nodes.has(e.src) && this.nodes.has(e.dst)) edges.set(edgeId(e), e);
      if (opt.merge) for (const id of [...edges.keys()]) { const e = edges.get(id); if (!this.nodes.has(e.src) || !this.nodes.has(e.dst)) edges.delete(id); }
      const before = new Set(this.edgeById.keys());
      this.edgeById = edges;
      this.edges = [...edges.values()];
      const edgesAdded = this.edges.filter((e) => !before.has(edgeId(e))).length;
      const edgesRemoved = [...before].filter((id) => !edges.has(id)).length;
      this._index();
      this._place(opt.anchor);
      if (added.length || removed.length || opt.reheat) this.reheat(added.length > this.nodes.size / 2 ? 1 : 0.5);
      this.request();
      return { added, removed, edgesAdded, edgesRemoved };
    }
    merge(data, anchor) { return this.setData(data, { merge: true, anchor }); }
    remove(keys) {
      const now = performance.now();
      for (const k of keys) { const n = this.nodes.get(k); if (n) n.dying = now; }
      this.reheat(0.3);
    }
    clear() { this.nodes.clear(); this.edges = []; this.edgeById = new Map(); this.adj = new Map(); this.selected = null; this.focus = null; this.request(); }

    _index() {
      this.adj = new Map();
      for (const n of this.nodes.values()) { n.deg = 0; this.adj.set(n.key, new Set()); }
      for (const e of this.edges) {
        const a = this.nodes.get(e.src), b = this.nodes.get(e.dst);
        a.deg++; b.deg++;
        this.adj.get(e.src).add(e.dst); this.adj.get(e.dst).add(e.src);
      }
      for (const n of this.nodes.values()) { n.mass = 1 + Math.sqrt(n.deg) * 0.5; n.r = this.o.radius(n.d, n); }
    }

    _place(anchor) {
      const anchorNode = anchor && this.nodes.get(anchor);
      const fresh = [...this.nodes.values()].filter((n) => Number.isNaN(n.x)).sort((a, b) => (a.key < b.key ? -1 : 1));
      if (this.o.seed) for (const n of fresh) { const p = this.o.seed(n.d, this); if (p) { n.x = p.x; n.y = p.y; } }
      for (let pass = 0; pass < 3; pass++) {
        for (const n of fresh) {
          if (!Number.isNaN(n.x)) continue;
          let base = anchorNode && !Number.isNaN(anchorNode.x) ? anchorNode : null;
          if (!base) for (const k of this.adj.get(n.key) || []) { const m = this.nodes.get(k); if (m && !Number.isNaN(m.x)) { base = m; break; } }
          if (!base && pass < 2) continue;
          const a = unit(n.key, "a") * TAU, r = 20 + unit(n.key, "r") * 40;
          n.x = (base ? base.x : (unit(n.key, "x") - 0.5) * 600) + Math.cos(a) * r;
          n.y = (base ? base.y : (unit(n.key, "y") - 0.5) * 600) + Math.sin(a) * r;
        }
      }
    }

    // ---------- simulation ----------
    reheat(a) { if (this.frozen) return; this.alpha = Math.max(this.alpha, a == null ? 0.6 : a); this.request(); }
    freeze(on) { this.frozen = on; if (on) this.alpha = 0; else this.reheat(0.3); }

    tick() {
      const nodes = [...this.nodes.values()].filter((n) => !n.dying);
      if (!nodes.length) return;
      const alpha = this.alpha;
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (const n of nodes) { if (n.x < x0) x0 = n.x; if (n.y < y0) y0 = n.y; if (n.x > x1) x1 = n.x; if (n.y > y1) y1 = n.y; }
      const root = quad(x0, y0, Math.max(x1 - x0, y1 - y0) + 1);
      for (const n of nodes) insert(root, n, 0);
      const k = -this.o.charge * alpha;
      for (const n of nodes) repel(root, n, k * (n.mass > 1 ? 1 : 0.8), 0.81);
      for (const e of this.edges) {
        const s = this.nodes.get(e.src), t = this.nodes.get(e.dst);
        if (s.dying || t.dying) continue;
        let dx = t.x + t.vx - s.x - s.vx, dy = t.y + t.vy - s.y - s.vy;
        const l = Math.sqrt(dx * dx + dy * dy) || 1;
        const dist = this.o.linkDistance(e, s.d, t.d);
        const str = this.o.linkStrength(e) / Math.min(s.deg, t.deg);
        const f = ((l - dist) / l) * alpha * str;
        dx *= f; dy *= f;
        const bias = s.deg / (s.deg + t.deg);
        t.vx -= dx * bias; t.vy -= dy * bias;
        s.vx += dx * (1 - bias); s.vy += dy * (1 - bias);
      }
      const g = this.o.gravity * alpha;
      for (const n of nodes) {
        const tg = this.o.target && this.o.target(n.d, n);
        if (tg) {
          const st = (tg.k == null ? 0.1 : tg.k) * alpha;
          if (tg.r != null) {
            const cx = tg.cx || 0, cy = tg.cy || 0;
            const dx = n.x - cx, dy = n.y - cy, d = Math.sqrt(dx * dx + dy * dy) || 1;
            const f = ((tg.r - d) / d) * st;
            n.vx += dx * f; n.vy += dy * f;
          }
          if (tg.x != null) n.vx += (tg.x - n.x) * st;
          if (tg.y != null) n.vy += (tg.y - n.y) * st;
        } else {
          n.vx -= n.x * g; n.vy -= n.y * g;
        }
        if (n.fx != null) { n.x = n.fx; n.y = n.fy; n.vx = n.vy = 0; continue; }
        n.vx *= 0.58; n.vy *= 0.58;
        n.x += n.vx; n.y += n.vy;
      }
      this.alpha += (0 - this.alpha) * 0.0228;
      if (this.alpha < 0.004) this.alpha = 0;
    }

    // ---------- camera ----------
    toWorld(px, py) { return [(px - this.W / 2) / this.cam.k + this.cam.x, (py - this.H / 2) / this.cam.k + this.cam.y]; }
    toScreen(x, y) { return [(x - this.cam.x) * this.cam.k + this.W / 2, (y - this.cam.y) * this.cam.k + this.H / 2]; }
    fly(x, y, k) { this.camTo = { x, y, k: k == null ? this.cam.k : k }; this.request(); }
    // Centre (x, y) in the part of the canvas no panel covers.
    flyVisible(x, y, k) { k = k == null ? (this.camTo || this.cam).k : k; this.fly(x + this.cover.right / 2 / k, y + this.cover.bottom / 2 / k, k); }
    fit(keys, animate = true) {
      const list = keys ? keys.map((k) => this.nodes.get(k)).filter(Boolean) : [...this.nodes.values()].filter((n) => !n.dying && this._visible(n));
      if (!list.length || !this.W) return;
      let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
      for (const n of list) { x0 = Math.min(x0, n.x - n.r); y0 = Math.min(y0, n.y - n.r); x1 = Math.max(x1, n.x + n.r); y1 = Math.max(y1, n.y + n.r); }
      const padX = 80 + Math.min(160, this.W * 0.12), top = this.o.topInset, bottom = this.o.bottomInset + 24;
      const k = Math.max(0.05, Math.min(2.4, Math.min((this.W - padX - 40) / (x1 - x0 || 1), (this.H - top - bottom) / (y1 - y0 || 1))));
      // Labels hang to the right of their node, and HUD panels cover the top and bottom edges.
      const cx = (x0 + x1) / 2 + 40 / k, cy = (y0 + y1) / 2 + (bottom - top) / 2 / k;
      if (animate) this.fly(cx, cy, k);
      else { this.cam = { x: cx, y: cy, k }; this.request(); }
    }
    zoomBy(f) { this.fly(this.cam.x, this.cam.y, Math.max(0.05, Math.min(6, (this.camTo || this.cam).k * f))); }

    // ---------- selection and highlight ----------
    select(key, opt) {
      this.selected = key && this.nodes.has(key) ? key : null;
      if (this.selected && (!opt || opt.focus !== false)) this.focusOn(this.selected);
      if (this.selected && opt && opt.fly) { const n = this.nodes.get(key); this.follow = key; this.flyVisible(n.x, n.y, Math.max(this.cam.k, 1.1)); }
      this.request();
    }
    focusOn(key) {
      if (!key) { this.focus = null; this.request(); return; }
      const nodes = new Set([key, ...(this.adj.get(key) || [])]);
      const edges = new Set(this.edges.filter((e) => (e.src === key || e.dst === key) && this._edgeVisible(e)).map(edgeId));
      this.focus = { nodes, edges, flow: false };
      this.request();
    }
    highlight(nodeKeys, edgeList, flow) {
      if (!nodeKeys) { this.focus = null; this.request(); return; }
      this.focus = { nodes: new Set(nodeKeys), edges: new Set((edgeList || []).map(edgeId)), flow: !!flow };
      this.request();
    }
    setEdgeFilter(fn) { this.edgeFilter = fn; this.request(); }
    setNodeFilter(fn) { this.nodeFilter = fn; this.request(); }
    _edgeVisible(e) { return !this.edgeFilter || this.edgeFilter(e); }
    _visible(n) { return !this.nodeFilter || this.nodeFilter(n.d); }
    pulse(src, dst, color, dur) { this.pulses.push({ src, dst, color, start: performance.now(), dur: dur || 1400 }); this.request(); }

    // ---------- rendering ----------
    resize() {
      const wasHidden = !this.W;
      const rect = this.canvas.getBoundingClientRect();
      this.dpr = Math.min(global.devicePixelRatio || 1, 2);
      this.W = rect.width; this.H = rect.height;
      this.canvas.width = Math.max(1, Math.round(rect.width * this.dpr));
      this.canvas.height = Math.max(1, Math.round(rect.height * this.dpr));
      // A view filled while hidden has never been fitted: fit it the first time it shows.
      if (wasHidden && this.W && this.nodes.size) { this.fit(null, false); setTimeout(() => this.fit(), 1200); }
      this.request();
    }
    request() { if (!this.running) { this.running = true; requestAnimationFrame((t) => this._frame(t)); } }

    _frame(t) {
      this.time = t;
      if (!this.canvas.isConnected || this.canvas.clientWidth === 0) { this.running = false; return; }
      if (Math.abs(this.canvas.clientWidth - this.W) > 1 || Math.abs(this.canvas.clientHeight - this.H) > 1) this.resize();
      if (this.alpha > 0 && !this.frozen) { this.tick(); if (this.nodes.size < 400) this.tick(); }
      let animating = this.alpha > 0;
      // Keep a node the user asked for in view while the layout still moves it.
      if (this.follow) {
        const n = this.nodes.get(this.follow);
        if (n && this.alpha > 0) { const k = (this.camTo || this.cam).k; this.camTo = { x: n.x + this.cover.right / 2 / k, y: n.y + this.cover.bottom / 2 / k, k }; }
        else if (!this.camTo) this.follow = null;
      }
      if (this.camTo) {
        const c = this.cam, g = this.camTo;
        c.x += (g.x - c.x) * 0.18; c.y += (g.y - c.y) * 0.18; c.k += (g.k - c.k) * 0.18;
        if (Math.abs(g.x - c.x) * c.k < 0.5 && Math.abs(g.y - c.y) * c.k < 0.5 && Math.abs(g.k - c.k) < 0.002) { this.cam = { ...g }; this.camTo = null; }
        animating = true;
      }
      for (const [key, n] of this.nodes) {
        if (n.dying && t - n.dying > 700) { this.nodes.delete(key); this._dropEdges(key); }
        else if (n.dying || (n.born && t - n.born < 1600)) animating = true;
      }
      this.pulses = this.pulses.filter((p) => t - p.start < p.dur);
      if (this.pulses.length) animating = true;
      if (this.focus && this.focus.flow) animating = true;
      if (this._hasAlarm) animating = true;
      this.draw();
      if (animating) requestAnimationFrame((tt) => this._frame(tt));
      else this.running = false;
    }
    _dropEdges(key) {
      this.edges = this.edges.filter((e) => e.src !== key && e.dst !== key);
      this.edgeById = new Map(this.edges.map((e) => [edgeId(e), e]));
      this._index();
    }

    draw() {
      const ctx = this.ctx, dpr = this.dpr, W = this.W, H = this.H, t = this.time, k = this.cam.k;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, W, H);
      if (!this.nodes.size) {
        ctx.fillStyle = "#6f8285"; ctx.font = "14px system-ui, sans-serif"; ctx.textAlign = "center";
        ctx.fillText(this.o.empty, W / 2, H / 2); ctx.textAlign = "start";
        return;
      }
      if (this.o.backdrop) { ctx.save(); this.o.backdrop(ctx, this); ctx.restore(); }
      const f = this.focus;
      const fade = (n) => { let a = 1; if (n.dying) a = Math.max(0, 1 - (t - n.dying) / 700); if (n.born && t - n.born < 500) a *= (t - n.born) / 500; return a; };

      // edges, batched by style
      const groups = new Map();
      for (const e of this.edges) {
        if (!this._edgeVisible(e)) continue;
        const s = this.nodes.get(e.src), d = this.nodes.get(e.dst);
        if (!s || !d || !this._visible(s) || !this._visible(d)) continue;
        const id = edgeId(e);
        const hot = f && f.edges.has(id);
        const dim = f && !hot;
        const w = Math.min(3.2, 0.7 + Math.log2(1 + (e.weight || 1)) * 0.35) * (hot ? 1.7 : 1);
        const color = this.o.edgeColor(e, hot);
        const alpha = (dim ? 0.05 : hot ? 0.95 : 0.5) * Math.min(fade(s), fade(d));
        const dash = e.provenance === "inferred" ? 1 : 0;
        const gk = color + "|" + w.toFixed(1) + "|" + alpha.toFixed(2) + "|" + dash;
        let g = groups.get(gk);
        if (!g) { g = { color, w, alpha, dash, list: [] }; groups.set(gk, g); }
        g.list.push([s, d, e, hot]);
      }
      const arrows = [];
      for (const g of groups.values()) {
        ctx.globalAlpha = g.alpha; ctx.strokeStyle = g.color; ctx.lineWidth = g.w;
        ctx.setLineDash(g.dash ? [4, 4] : []);
        ctx.beginPath();
        for (const [s, d, e, hot] of g.list) {
          const [x1, y1] = this.toScreen(s.x, s.y), [x2, y2] = this.toScreen(d.x, d.y);
          ctx.moveTo(x1, y1); ctx.lineTo(x2, y2);
          if (hot || (k > 1.4 && g.alpha > 0.3)) arrows.push([x1, y1, x2, y2, d.r * k, g.color, g.alpha]);
        }
        ctx.stroke();
      }
      ctx.setLineDash([]);
      for (const [x1, y1, x2, y2, rr, color, alpha] of arrows) {
        const a = Math.atan2(y2 - y1, x2 - x1), r = Math.max(rr, 3) + 2, s = 6;
        const ax = x2 - Math.cos(a) * r, ay = y2 - Math.sin(a) * r;
        ctx.globalAlpha = alpha; ctx.fillStyle = color; ctx.beginPath();
        ctx.moveTo(ax, ay); ctx.lineTo(ax - Math.cos(a - 0.45) * s, ay - Math.sin(a - 0.45) * s);
        ctx.lineTo(ax - Math.cos(a + 0.45) * s, ay - Math.sin(a + 0.45) * s); ctx.closePath(); ctx.fill();
      }
      // flowing particles on highlighted edges
      if (f && f.flow) {
        for (const id of f.edges) {
          const e = this.edgeById.get(id); if (!e) continue;
          const s = this.nodes.get(e.src), d = this.nodes.get(e.dst); if (!s || !d) continue;
          const [x1, y1] = this.toScreen(s.x, s.y), [x2, y2] = this.toScreen(d.x, d.y);
          for (let i = 0; i < 2; i++) {
            const p = ((t / 1400) + unit(id, "p" + i)) % 1;
            ctx.globalAlpha = 0.95; ctx.fillStyle = this.o.edgeColor(e, true);
            ctx.beginPath(); ctx.arc(x1 + (x2 - x1) * p, y1 + (y2 - y1) * p, 2.4, 0, TAU); ctx.fill();
          }
        }
      }
      // packet pulses
      for (const p of this.pulses) {
        const s = this.nodes.get(p.src), d = this.nodes.get(p.dst); if (!s || !d) continue;
        const q = Math.min(1, (t - p.start) / p.dur), e = 1 - Math.pow(1 - q, 3);
        const [x1, y1] = this.toScreen(s.x, s.y), [x2, y2] = this.toScreen(d.x, d.y);
        const x = x1 + (x2 - x1) * e, y = y1 + (y2 - y1) * e;
        ctx.globalAlpha = 1 - q * 0.6; ctx.fillStyle = p.color;
        ctx.beginPath(); ctx.arc(x, y, 3.2, 0, TAU); ctx.fill();
        ctx.globalAlpha = 0.25 * (1 - q); ctx.beginPath(); ctx.arc(x, y, 9, 0, TAU); ctx.fill();
      }

      // nodes
      this._hasAlarm = false;
      const labels = [];
      const order = [...this.nodes.values()].sort((a, b) => a.r - b.r);
      for (const n of order) {
        if (!this._visible(n)) continue;
        const [x, y] = this.toScreen(n.x, n.y);
        const r = Math.max(1.6, n.r * Math.min(1.6, Math.max(0.55, k)));
        if (x < -40 || y < -40 || x > W + 40 || y > H + 40) continue;
        const hot = !f || f.nodes.has(n.key);
        const a = fade(n) * (hot ? 1 : 0.13);
        const color = this.o.nodeColor(n.d);
        const alarm = n.d.alarm;
        if (alarm) this._hasAlarm = true;
        if ((n.key === this.selected || alarm || n.d.glow) && a > 0.2) {
          const pulse = alarm ? 0.5 + 0.5 * Math.sin(t / 260) : 0.6;
          const gr = ctx.createRadialGradient(x, y, r * 0.5, x, y, r * (3 + pulse * 2));
          gr.addColorStop(0, color); gr.addColorStop(1, "rgba(0,0,0,0)");
          ctx.globalAlpha = 0.35 * a; ctx.fillStyle = gr; ctx.beginPath(); ctx.arc(x, y, r * (3 + pulse * 2), 0, TAU); ctx.fill();
        }
        if (n.born && t - n.born < 1600) {
          const q = (t - n.born) / 1600;
          ctx.globalAlpha = (1 - q) * 0.9; ctx.strokeStyle = color; ctx.lineWidth = 1.5;
          ctx.beginPath(); ctx.arc(x, y, r + 4 + q * 26, 0, TAU); ctx.stroke();
        }
        const shape = SHAPES[this.o.shape(n.d)] || SHAPES.circle;
        ctx.globalAlpha = a;
        ctx.beginPath(); shape(ctx, x, y, r);
        if (n.d.hollow) { ctx.fillStyle = "#0b1012"; ctx.fill(); ctx.lineWidth = Math.max(1.5, r * 0.28); ctx.strokeStyle = color; ctx.stroke(); }
        else { ctx.fillStyle = color; ctx.fill(); }
        if (n.d.security && !n.d.hollow) { ctx.lineWidth = 1.5; ctx.strokeStyle = "#e6ecec"; ctx.globalAlpha = a * 0.8; ctx.beginPath(); shape(ctx, x, y, r + 2.5); ctx.stroke(); }
        if (n.d.change && a > 0.2) {
          // Changed recently: a slow marching ring, green added, amber changed, red removed nearby.
          const c = CHANGE_COLOR[n.d.change] || CHANGE_COLOR["~"];
          ctx.globalAlpha = a * 0.95; ctx.strokeStyle = c; ctx.lineWidth = 2;
          ctx.setLineDash([3, 4]); ctx.lineDashOffset = -t / 70;
          ctx.beginPath(); ctx.arc(x, y, r + 6.5, 0, TAU); ctx.stroke();
          ctx.setLineDash([]); ctx.lineDashOffset = 0;
          this._hasAlarm = true;
        }
        if (n.d.watched && a > 0.2) {
          ctx.globalAlpha = a; ctx.fillStyle = "#f7d24a"; ctx.beginPath();
          star(ctx, x - r * 0.75 - 2, y - r * 0.75 - 2, 4.2); ctx.fill();
        }
        if (n.key === this.selected) { ctx.globalAlpha = 1; ctx.lineWidth = 2; ctx.strokeStyle = "#ffffff"; ctx.beginPath(); shape(ctx, x, y, r + 4); ctx.stroke(); }
        if (n.fx != null) { ctx.globalAlpha = a; ctx.fillStyle = "#e6ecec"; ctx.beginPath(); ctx.arc(x + r * 0.7, y - r * 0.7, 2, 0, TAU); ctx.fill(); }
        const important = n.key === this.selected || n.key === this.hover || this.o.alwaysLabel(n.d) || (f && f.nodes.has(n.key) && f.nodes.size < 60);
        if (this.labelsOn && a > 0.3 && (important || (r >= 4 && k > 0.85) || k > 1.8)) {
          const top = n.key === this.selected || n.key === this.hover;
          labels.push({ n, x, y, r, a, top, pri: top ? 99 : important ? 20 + r : r });
        }
      }
      // labels with greedy collision avoidance
      labels.sort((p, q) => q.pri - p.pri);
      const placed = [];
      ctx.font = "11px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.textBaseline = "middle";
      ctx.lineJoin = "round";
      for (const L of labels.slice(0, 260)) {
        const text = String(this.o.label(L.n.d)).slice(0, 40);
        const w = ctx.measureText(text).width, x = L.x + L.r + 5, y = L.y;
        const box = [x - 2, y - 8, x + w + 2, y + 8];
        if (!L.top && placed.some((b) => !(box[2] < b[0] || box[0] > b[2] || box[3] < b[1] || box[1] > b[3]))) continue;
        placed.push(box);
        ctx.globalAlpha = L.a;
        ctx.strokeStyle = "rgba(8,12,14,0.92)"; ctx.lineWidth = 3.5; ctx.strokeText(text, x, y);
        ctx.fillStyle = L.pri >= 20 ? "#f2f6f6" : "#b9c6c8"; ctx.fillText(text, x, y);
      }
      ctx.globalAlpha = 1; ctx.textBaseline = "alphabetic";
    }

    // ---------- input ----------
    pick(px, py) {
      let best = null, bd = Infinity;
      for (const n of this.nodes.values()) {
        if (n.dying || !this._visible(n)) continue;
        const [x, y] = this.toScreen(n.x, n.y);
        const r = Math.max(10, n.r * this.cam.k + 4);
        const d = (x - px) ** 2 + (y - py) ** 2;
        if (d < r * r && d < bd) { bd = d; best = n; }
      }
      return best;
    }
    _bind() {
      const c = this.canvas, pts = new Map();
      let mode = null, start = null, lastTap = { key: null, t: 0 };
      const pos = (ev) => { const r = c.getBoundingClientRect(); return [ev.clientX - r.left, ev.clientY - r.top]; };
      c.addEventListener("pointerdown", (ev) => {
        c.setPointerCapture(ev.pointerId);
        pts.set(ev.pointerId, pos(ev));
        if (pts.size === 2) {
          const [a, b] = [...pts.values()];
          mode = { type: "pinch", d: Math.hypot(a[0] - b[0], a[1] - b[1]), k: this.cam.k, world: this.toWorld((a[0] + b[0]) / 2, (a[1] + b[1]) / 2) };
          return;
        }
        const [x, y] = pos(ev);
        const hit = this.pick(x, y);
        start = { x, y, moved: false, cam: { ...this.cam } };
        this.camTo = null; this.follow = null;
        mode = hit ? { type: "node", n: hit } : { type: "pan" };
      });
      c.addEventListener("pointermove", (ev) => {
        const p = pos(ev);
        if (pts.has(ev.pointerId)) pts.set(ev.pointerId, p);
        if (!mode) {
          const hit = this.pick(p[0], p[1]);
          const key = hit ? hit.key : null;
          if (key !== this.hover) { this.hover = key; c.style.cursor = key ? "pointer" : "grab"; this.request(); }
          this.o.onHover(hit ? hit.d : null, p[0], p[1]);
          return;
        }
        if (mode.type === "pinch" && pts.size === 2) {
          const [a, b] = [...pts.values()];
          const d = Math.hypot(a[0] - b[0], a[1] - b[1]);
          const k = Math.max(0.05, Math.min(6, mode.k * d / mode.d));
          const mx = (a[0] + b[0]) / 2, my = (a[1] + b[1]) / 2;
          this.cam.k = k;
          this.cam.x = mode.world[0] - (mx - this.W / 2) / k;
          this.cam.y = mode.world[1] - (my - this.H / 2) / k;
          this.request();
          return;
        }
        if (!start) return;
        const dx = p[0] - start.x, dy = p[1] - start.y;
        if (Math.abs(dx) + Math.abs(dy) > 5) start.moved = true;
        if (!start.moved) return;
        if (mode.type === "pan") {
          this.cam.x = start.cam.x - dx / this.cam.k; this.cam.y = start.cam.y - dy / this.cam.k;
          c.style.cursor = "grabbing";
        } else if (mode.type === "node") {
          const [wx, wy] = this.toWorld(p[0], p[1]);
          mode.n.fx = wx; mode.n.fy = wy; mode.n.x = wx; mode.n.y = wy;
          this.reheat(0.25);
        }
        this.request();
      });
      const end = (ev) => {
        pts.delete(ev.pointerId);
        if (mode && mode.type === "pinch") { if (pts.size === 0) mode = null; start = null; return; }
        if (!mode) return;
        const was = mode; mode = null; c.style.cursor = "grab";
        if (start && !start.moved) {
          if (was.type === "node") {
            const now = performance.now();
            if (lastTap.key === was.n.key && now - lastTap.t < 350) { this.o.onDouble(was.n.d); lastTap = { key: null, t: 0 }; }
            else { lastTap = { key: was.n.key, t: now }; this.select(was.n.key); this.o.onSelect(was.n.d); }
          } else { this.select(null); this.focusOn(null); this.o.onBackground(); }
        } else if (was.type === "node" && !ev.shiftKey) {
          // A plain drag leaves the node where it was dropped until it is double-clicked or unpinned.
          was.n.pinned = true;
        }
        start = null;
      };
      c.addEventListener("pointerup", end);
      c.addEventListener("pointercancel", end);
      c.addEventListener("pointerleave", () => { if (!mode && this.hover) { this.hover = null; this.o.onHover(null); this.request(); } });
      c.addEventListener("wheel", (ev) => {
        ev.preventDefault();
        this.follow = null;
        const [px, py] = pos(ev);
        const before = this.toWorld(px, py);
        const factor = Math.exp(-ev.deltaY * (ev.ctrlKey ? 0.01 : 0.0016));
        this.camTo = null;
        this.cam.k = Math.max(0.05, Math.min(6, this.cam.k * factor));
        const after = this.toWorld(px, py);
        this.cam.x += before[0] - after[0]; this.cam.y += before[1] - after[1];
        this.request();
      }, { passive: false });
    }
    unpinAll() { for (const n of this.nodes.values()) { n.fx = n.fy = null; n.pinned = false; } this.reheat(0.3); }
  }

  global.RG = { GraphView, hash, unit, edgeId };
})(window);
