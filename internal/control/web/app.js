"use strict";
const state = { key: sessionStorage.getItem("key") || "", me: null, range: "1h", cluster: "", editing: null };
const RANK = { viewer: 1, operator: 2, owner: 3, platform: 4 };
const can = (role) => state.me && RANK[state.me.role] >= RANK[role];
let timer = 0;
let generation = 0;

async function request(path, query = {}, options = {}) {
  const params = new URLSearchParams();
  const org = $("org").value;
  if (org) params.set("org", org);
  for (const [k, v] of Object.entries(query)) if (v) params.set(k, v);
  const headers = { Authorization: "Bearer " + state.key, ...options.headers };
  let body = options.body;
  if (options.json) { body = JSON.stringify(options.json); headers["Content-Type"] = "application/json"; }
  const res = await fetch("/api/v1" + path + (params.size ? "?" + params : ""), { method: options.method || "GET", headers, body });
  if (!res.ok) {
    const e = await res.json().catch(() => ({}));
    throw Object.assign(new Error(e.error || res.statusText), { status: res.status });
  }
  return res;
}
async function api(path, query, options) {
  const res = await request(path, query, options);
  return res.status === 204 ? null : res.json();
}
async function download(path, query, name) {
  try {
    const url = URL.createObjectURL(await (await request(path, query)).blob());
    h("a", { href: url, download: name }).click();
    URL.revokeObjectURL(url);
  } catch (e) { fail(e); }
}

function fail(e) {
  if (e.status === 401) logout(e.message);
  else $("error").textContent = e.message;
}

// act runs a user action, asking for confirmation when given a question.
async function act(question, work, done = "", redraw = true) {
  if (question && !(await ask(question))) return;
  $("error").textContent = "";
  try {
    await work();
    if (done) toast(done);
    if (redraw) await render();
  } catch (e) { fail(e); }
}

function modal(...content) {
  const dialog = h("dialog", {}, ...content);
  dialog.addEventListener("close", () => dialog.remove());
  document.body.append(dialog);
  dialog.showModal();
  return dialog;
}
function ask(question) {
  return new Promise((resolve) => {
    let answer = false;
    const d = modal(h("p", {}, question), h("div", { class: "toolbar" },
      h("button", { class: "primary", onclick: () => { answer = true; d.close(); } }, "Confirmar"),
      h("button", { onclick: () => d.close() }, "Cancelar")));
    d.addEventListener("close", () => resolve(answer));
  });
}
function reveal(title, secret) {
  const d = modal(h("h3", {}, title), h("pre", {}, secret), h("div", { class: "toolbar" },
    h("button", { class: "primary", onclick: () => navigator.clipboard.writeText(secret).then(() => toast("Copiado")) }, "Copiar"),
    h("button", { onclick: () => d.close() }, "Fechar")));
}
function toast(text) {
  const t = h("div", { class: "toast", role: "status" }, text);
  document.body.append(t);
  setTimeout(() => t.remove(), 2500);
}

const current = () => PAGES[location.hash.slice(1)] ? location.hash.slice(1) : "overview";

async function render(quiet) {
  if (!state.me || !$("org").value) return;
  const name = current(), page = PAGES[name], mine = ++generation;
  clearTimeout(timer);
  for (const a of $("nav").children) a.classList.toggle("active", a.hash === "#" + name);
  $("title").textContent = page.title;
  $("range").hidden = !["overview", "analytics", "infra"].includes(name);
  try {
    if (page.role && !can(page.role)) throw new Error("Seu papel não permite abrir esta seção");
    const data = await page.load();
    if (mine !== generation) return; // a newer navigation won
    const busy = quiet && (document.querySelector("dialog") || $("page").contains(document.activeElement) && document.activeElement.tagName !== "BUTTON");
    if (!busy) {
      hideTip();
      const scroll = window.scrollY;
      $("page").replaceChildren(...page.draw(data).filter(Boolean));
      if (quiet) window.scrollTo(0, scroll);
    }
    $("error").textContent = "";
  } catch (e) {
    if (mine !== generation) return;
    if (!quiet) $("page").replaceChildren();
    fail(e);
  }
  // Long periods change slowly and cost more to aggregate.
  if (page.live && state.me) timer = setTimeout(() => render(true), state.range === "15m" || state.range === "1h" ? 5000 : 60000);
}

async function loadClusters() {
  const list = await api("/clusters");
  $("cluster").replaceChildren(h("option", { value: "" }, "Todos os clusters"), ...list.map((c) => h("option", { value: c.name }, c.name)));
  state.cluster = "";
  state.editing = null;
}
async function loadOrgs() {
  const selected = $("org").value;
  $("org").value = "";
  const orgs = state.me.role === "platform" ? await api("/orgs") : [state.me.organization];
  $("org").replaceChildren(...orgs.map((o) => new Option(o.name, o.id)));
  if (orgs.some((o) => o.id === selected)) $("org").value = selected;
  $("org").hidden = orgs.length < 2;
  return orgs;
}

function logout(message) {
  clearTimeout(timer);
  generation++;
  sessionStorage.removeItem("key");
  state.key = "";
  state.me = null;
  $("org").replaceChildren();
  $("page").replaceChildren();
  $("shell").hidden = true;
  $("login").hidden = false;
  $("login-error").textContent = message || "";
}

async function start() {
  try {
    state.me = await api("/me");
    $("who").textContent = state.me.name + " · " + state.me.role;
    $("nav").replaceChildren(...Object.entries(PAGES).filter(([, p]) => !p.role || can(p.role)).map(([id, p]) => h("a", { href: "#" + id }, p.title)));
    const orgs = await loadOrgs();
    $("login").hidden = true;
    $("shell").hidden = false;
    if (!orgs.length) {
      const name = h("input", { placeholder: "minha-empresa", "aria-label": "Nome da organização" });
      $("page").replaceChildren(panel("Crie a primeira organização", h("div", { class: "toolbar" }, name,
        h("button", { class: "primary", onclick: () => act(null, async () => { await api("/orgs", {}, { method: "POST", json: { name: name.value.trim() } }); await start(); }, "", false) }, "Criar"))));
      return;
    }
    await loadClusters();
    await render();
  } catch (e) { logout(e.message); }
}

$("range").replaceChildren(...["15m", "1h", "24h", "7d"].map((r) => h("button", { type: "button", "aria-pressed": String(r === state.range), onclick: (e) => {
  state.range = r;
  for (const b of $("range").children) b.setAttribute("aria-pressed", String(b === e.currentTarget));
  render();
} }, r)));
$("login").addEventListener("submit", (event) => {
  event.preventDefault();
  state.key = $("key").value.trim();
  $("key").value = "";
  sessionStorage.setItem("key", state.key);
  start();
});
$("logout").addEventListener("click", () => logout());
$("org").addEventListener("change", async () => { await loadClusters(); render(); });
$("cluster").addEventListener("change", () => { state.cluster = $("cluster").value; state.editing = null; render(); });
window.addEventListener("hashchange", () => render());
if (state.key) start();
