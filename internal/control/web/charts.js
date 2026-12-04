"use strict";
const NS = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) el.setAttribute(k, v);
  el.append(...children.flat().filter(Boolean));
  return el;
}

function legend(series) {
  return h("div", { class: "legend" }, series.map((x) => h("span", {}, h("i", { class: "swatch " + x.cls }), x.name)));
}

function niceMax(v) {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  for (const m of [1, 2, 4, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

function clock(date, span) {
  const d = new Date(date);
  return span > 2 * 864e5 ? d.toLocaleDateString("pt-BR", { day: "2-digit", month: "2-digit" })
    : d.toLocaleTimeString("pt-BR", { hour: "2-digit", minute: "2-digit" });
}

// timeChart draws lines or stacked columns over time with one value axis.
// Missing values (null) leave gaps rather than pretending to be zero.
function timeChart({ points, series, format, stacked, label, base = 1000 }) {
  const W = 640, H = 220, L = 52, R = 10, T = 10, B = 24;
  const values = points.map((p) => series.map((x) => x.get(p)));
  const highest = Math.max(0, ...values.map((v) => stacked ? v.reduce((a, b) => a + (b || 0), 0) : Math.max(0, ...v.map((x) => x || 0))));
  const unit = base === 1000 || highest < 1 ? 1 : base ** Math.floor(Math.log(highest) / Math.log(base));
  const top = niceMax(highest / unit) * unit;
  const n = Math.max(points.length, 1);
  const slot = (W - L - R) / n;
  const x = (i) => L + slot * (i + 0.5);
  const y = (v) => T + (H - T - B) * (1 - v / top);
  const span = points.length ? new Date(points[points.length - 1].at) - new Date(points[0].at) : 0;
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, class: "chart", role: "img", "aria-label": label });
  for (let i = 0; i <= 4; i++) {
    const v = (top * i) / 4;
    svg.append(s("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), class: i ? "grid" : "axis" }),
      s("text", { x: L - 6, y: y(v) + 4, class: "tick end" }, format(v)));
  }
  const every = Math.ceil(n / 6);
  points.forEach((p, i) => { if (i % every === 0) svg.append(s("text", { x: x(i), y: H - 6, class: "tick mid" }, clock(p.at, span))); });

  if (stacked) {
    const width = Math.max(1, Math.min(18, slot - 2));
    values.forEach((v, i) => {
      let base = 0;
      v.forEach((value, k) => {
        if (!value) return;
        const y0 = y(base), y1 = y(base + value);
        svg.append(s("rect", { x: x(i) - width / 2, y: y1, width, height: Math.max(0.8, y0 - y1 - (base ? 1.5 : 0)), rx: Math.min(2, width / 2), class: "fill " + series[k].cls }));
        base += value;
      });
    });
  } else {
    series.forEach((line, k) => {
      let d = "", open = false;
      values.forEach((v, i) => {
        if (v[k] === null || v[k] === undefined) { open = false; return; }
        d += (open ? "L" : "M") + x(i).toFixed(1) + " " + y(v[k]).toFixed(1);
        open = true;
        const alone = (values[i - 1]?.[k] ?? null) === null && (values[i + 1]?.[k] ?? null) === null;
        if (alone) svg.append(s("circle", { cx: x(i), cy: y(v[k]), r: 4, class: "fill ring " + line.cls }));
      });
      if (d) svg.append(s("path", { d, class: "line " + line.cls }));
    });
  }

  const cross = s("line", { y1: T, y2: H - B, class: "cross", visibility: "hidden" });
  const hit = s("rect", { x: L, y: T, width: W - L - R, height: H - T - B, class: "hit", tabindex: 0 });
  let focus = points.length - 1;
  const show = (event, i) => {
    cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.setAttribute("visibility", "visible");
    showTip(event, [when(points[i].at), ...series.map((line, k) => [line.name, values[i][k] === null || values[i][k] === undefined ? "sem dados" : format(values[i][k]), line.cls])]);
  };
  hit.addEventListener("pointermove", (e) => {
    const box = svg.getBoundingClientRect();
    focus = Math.max(0, Math.min(n - 1, Math.floor((((e.clientX - box.left) / box.width) * W - L) / slot)));
    if (points[focus]) show(e, focus);
  });
  hit.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowLeft" && e.key !== "ArrowRight") return;
    e.preventDefault();
    focus = Math.max(0, Math.min(n - 1, focus + (e.key === "ArrowLeft" ? -1 : 1)));
    show(e, focus);
  });
  const clear = () => { cross.setAttribute("visibility", "hidden"); hideTip(); };
  hit.addEventListener("pointerleave", clear);
  hit.addEventListener("blur", clear);
  svg.append(cross, hit);
  return h("div", {}, series.length > 1 ? legend(series) : null, svg);
}

// barList shows magnitudes with their values written next to them.
function barList(items, format) {
  const top = Math.max(1, ...items.map((i) => i.value));
  if (!items.length) return h("p", { class: "muted" }, "Sem dados no período");
  return h("div", { class: "bars" }, items.map((i) => {
    const bar = s("svg", { viewBox: "0 0 100 8", preserveAspectRatio: "none" },
      s("rect", { width: 100, height: 8, class: "track" }),
      s("rect", { width: i.value ? Math.max(0.8, (100 * i.value) / top) : 0, height: 8, class: "fill s1" }));
    return h("div", { class: "bar" }, h("span", {}, i.label), bar, h("b", {}, format(i.value)), i.note ? h("small", {}, i.note) : null);
  }));
}

const project = (lat, lon) => [((lon + 180) / 360) * 1000, ((90 - lat) / 180) * 500];

// worldMap places load balancer nodes and backends, and links each backend to
// the nodes that send it traffic.
function worldMap(nodes, backends) {
  const svg = s("svg", { viewBox: "0 18 1000 392", class: "map", role: "img", "aria-label": "Mapa mundial dos nós e backends" });
  for (let lon = -150; lon <= 150; lon += 30) svg.append(s("line", { x1: project(0, lon)[0], x2: project(0, lon)[0], y1: 0, y2: 500, class: "graticule" }));
  for (let lat = -60; lat <= 60; lat += 30) svg.append(s("line", { y1: project(lat, 0)[1], y2: project(lat, 0)[1], x1: 0, x2: 1000, class: "graticule" }));
  for (const d of WORLD) svg.append(s("path", { d, class: "land" }));

  // Markers sharing a place are fanned out so none hides another.
  const used = new Map();
  const place = (item) => {
    let [x, y] = project(item.location.lat, item.location.lon);
    const key = Math.round(x / 8) + "," + Math.round(y / 8);
    const k = used.get(key) || 0;
    used.set(key, k + 1);
    if (k) { x += Math.cos(k * 2.4) * (19 + k * 3); y += Math.sin(k * 2.4) * (19 + k * 3); }
    return [x, y];
  };
  const maxRps = Math.max(1, ...nodes.map((n) => n.rps));
  const placed = nodes.filter((n) => n.location).map((n) => ({ ...n, xy: place(n) }));
  const targets = backends.filter((b) => b.location).map((b) => ({ ...b, xy: place(b) }));

  for (const b of targets) {
    for (const n of placed.filter((n) => n.cluster === b.cluster && b.nodes.includes(n.id))) {
      const [x1, y1] = n.xy, [x2, y2] = b.xy;
      const lift = Math.min(90, Math.hypot(x2 - x1, y2 - y1) / 4);
      svg.append(s("path", { d: `M${x1} ${y1}Q${(x1 + x2) / 2} ${(y1 + y2) / 2 - lift} ${x2} ${y2}`, class: "arc " + (b.healthy && n.online ? (n.rps > 0 ? "live" : "") : "broken") }));
    }
  }
  const interactive = (el, lines) => {
    el.setAttribute("tabindex", "0");
    el.addEventListener("pointermove", (e) => showTip(e, lines));
    el.addEventListener("focus", (e) => showTip(e, lines));
    el.addEventListener("pointerleave", hideTip);
    el.addEventListener("blur", hideTip);
    return el;
  };
  for (const b of targets) {
    const [x, y] = b.xy;
    const mark = s("g", { class: "marker" },
      s("circle", { cx: x, cy: y, r: 12, class: "hit" }),
      s("rect", { x: x - 4.5, y: y - 4.5, width: 9, height: 9, rx: 2, class: "backend " + (b.healthy ? "good" : "critical") }));
    if (!b.healthy) mark.append(s("path", { d: `M${x - 3} ${y - 3}l6 6m0-6l-6 6`, class: "cut" }));
    svg.append(interactive(mark, ["Backend " + b.name, ["Pool", b.pool], ["Local", b.location.region || "coordenadas"], ["Estado", b.healthy ? "saudável" : "fora"]]));
  }
  for (const n of placed) {
    const [x, y] = n.xy;
    const r = 6 + 9 * Math.sqrt(n.rps / maxRps) * (n.rps > 0 ? 1 : 0);
    const g = s("g", { class: "marker" });
    if (n.online && n.rps > 0) g.append(s("circle", { cx: x, cy: y, r, class: "pulse " + n.level }));
    g.append(s("circle", { cx: x, cy: y, r: Math.max(r, 12), class: "hit" }), s("circle", { cx: x, cy: y, r, class: "node " + n.level }));
    if (n.level !== "good") g.append(s("text", { x, y: y + 3.5, class: "glyph" }, ICONS[n.level]));
    g.append(s("text", { x, y: y - r - 5, class: "place" }, n.name));
    svg.append(interactive(g, ["Nó " + n.name, ["Região", n.location.region || "coordenadas"], ["Estado", n.state],
      ["Requisições/s", short(n.rps)], ["Latência p95", ms(n.p95)], ["Erros 5xx", pct(n.errorRate)]]));
  }
  const key = h("div", { class: "legend" },
    h("span", {}, badge("good", "nó saudável")), h("span", {}, badge("warning", "com problema")), h("span", {}, badge("critical", "offline")),
    h("span", { class: "muted" }, "■ backend · tamanho do círculo = requisições/s"));
  const missing = nodes.length - placed.length;
  return h("div", {}, svg, key, missing ? h("p", { class: "muted" }, `${missing} nó(s) sem localização: inicie o agent com --region ou --location.`) : null);
}
