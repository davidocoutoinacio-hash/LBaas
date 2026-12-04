"use strict";
// Server data only ever reaches the page through textContent and attributes.
const $ = (id) => document.getElementById(id);

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

const nf = new Intl.NumberFormat("pt-BR");
const compact = new Intl.NumberFormat("pt-BR", { notation: "compact", maximumFractionDigits: 1 });
const num = (v) => nf.format(Math.round(v || 0));
const short = (v) => (Math.abs(v) < 10000 ? nf.format(Math.round((v || 0) * 10) / 10) : compact.format(v));
const ms = (v) => (v === null || v === undefined ? "–" : v.toLocaleString("pt-BR", { maximumFractionDigits: v < 10 ? 1 : 0 }) + " ms");
const pct = (v, digits = 2) => (v === null || v === undefined ? "–" : (v * 100).toLocaleString("pt-BR", { maximumFractionDigits: digits }) + "%");
const when = (v) => (v ? new Date(v).toLocaleString("pt-BR") : "nunca");
function bytes(v) {
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toLocaleString("pt-BR", { maximumFractionDigits: 1 }) + " " + units[i];
}
const money = (cents, currency) => (cents / 100).toLocaleString("pt-BR", { style: "currency", currency: (currency || "usd").toUpperCase() });

// Status is always an icon and a word, never colour alone.
const ICONS = { good: "●", warning: "▲", serious: "◆", critical: "✕", info: "ℹ", none: "○" };
function badge(level, text) {
  return h("span", { class: "badge " + level }, h("i", { "aria-hidden": "true" }, ICONS[level] || ICONS.none), text);
}

function table(head, rows, empty = "Nada para mostrar") {
  return h("div", { class: "scroll" }, h("table", {},
    h("thead", {}, h("tr", {}, head.map((c) => h("th", {}, c)))),
    h("tbody", {}, rows.length ? rows.map((r) => h("tr", {}, r.map((c) => h("td", {}, c))))
      : h("tr", {}, h("td", { colspan: head.length, class: "muted" }, empty)))));
}

function panel(title, ...body) {
  return h("section", { class: "panel" }, title ? h("h3", {}, title) : null, ...body);
}

function tile(label, value, note, level) {
  return h("div", { class: "tile" }, h("span", {}, label), h("b", {}, value),
    note ? (level ? badge(level, note) : h("small", {}, note)) : null);
}

function showTip(event, lines) {
  const tip = $("tooltip");
  tip.replaceChildren(...lines.map((l, i) => {
    if (!Array.isArray(l)) return h(i ? "div" : "strong", {}, l);
    const key = h("i", { class: "swatch " + l[2] });
    return h("div", { class: "row" }, l[2] ? key : null, h("span", {}, l[0]), h("b", {}, l[1]));
  }));
  tip.hidden = false;
  const box = event.target.getBoundingClientRect();
  const x = event.clientX || box.left, y = event.clientY || box.top;
  const w = tip.offsetWidth, height = tip.offsetHeight;
  tip.style.left = Math.max(8, x + w + 24 > innerWidth ? x - w - 14 : x + 14) + "px";
  tip.style.top = Math.max(8, y + height + 24 > innerHeight ? y - height - 14 : y + 14) + "px";
}
const hideTip = () => { $("tooltip").hidden = true; };
