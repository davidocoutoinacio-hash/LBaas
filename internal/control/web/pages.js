"use strict";
const SERIES = {
  rps: [{ name: "Requisições/s", cls: "s1", get: (p) => (p.reported ? p.rps : null) }],
  latency: [
    { name: "p50", cls: "s1", get: (p) => p.p50 },
    { name: "p95", cls: "s2", get: (p) => p.p95 },
    { name: "p99", cls: "s3", get: (p) => p.p99 },
  ],
  status: [
    { name: "● 2xx", cls: "good", get: (p) => p.status2xx },
    { name: "○ 3xx", cls: "neutral", get: (p) => p.status3xx },
    { name: "▲ 4xx", cls: "warning", get: (p) => p.status4xx },
    { name: "✕ 5xx", cls: "critical", get: (p) => p.status5xx },
  ],
  bytes: [
    { name: "Entrada", cls: "s1", get: (p) => (p.reported ? p.bytesIn : null) },
    { name: "Saída", cls: "s2", get: (p) => (p.reported ? p.bytesOut : null) },
  ],
  connections: [{ name: "Conexões abertas", cls: "s1", get: (p) => (p.reported ? p.connections : null) }],
};
const charts = {
  rps: (a) => panel("Requisições por segundo", timeChart({ points: a.series, series: SERIES.rps, format: short, label: "Requisições por segundo" })),
  latency: (a) => panel("Latência", timeChart({ points: a.series, series: SERIES.latency, format: (v) => ms(v), label: "Percentis de latência" })),
  status: (a) => panel("Respostas por classe", timeChart({ points: a.series, series: SERIES.status, format: short, stacked: true, label: "Respostas HTTP por classe" })),
  bytes: (a) => panel("Dados trafegados", timeChart({ points: a.series, series: SERIES.bytes, format: bytes, base: 1024, label: "Bytes de entrada e saída" })),
  connections: (a) => panel("Conexões simultâneas", timeChart({ points: a.series, series: SERIES.connections, format: short, label: "Conexões abertas" })),
};

// fleet joins the node list with the analytics of the period.
function fleet(data) {
  const { nodes, analytics } = data;
  const mine = nodes.filter((n) => !state.cluster || n.cluster === state.cluster);
  const traffic = new Map(analytics.nodes.map((x) => [x.name, x]));
  const places = new Map();
  const list = mine.map((n) => {
    const st = n.status || {};
    const t = traffic.get(n.id) || {};
    const backends = (st.pools || []).flatMap((p) => p.backends.map((b) => ({ ...b, pool: p.name })));
    const down = backends.filter((b) => !b.healthy && !b.draining).length;
    let level = "good", label = "saudável";
    if (!n.online) { level = "critical"; label = "offline"; }
    else if (!st.proxyReady || down || !n.inSync) { level = "warning"; label = down ? down + " backend(s) fora" : !n.inSync ? "configuração pendente" : "proxy indisponível"; }
    for (const b of backends) {
      if (!b.location || (!b.location.lat && !b.location.lon)) continue;
      const key = [n.cluster, b.pool, b.name].join("/");
      const seen = places.get(key) || { name: b.name, pool: b.pool, cluster: n.cluster, location: b.location, healthy: false, nodes: [] };
      seen.healthy = seen.healthy || (n.online && b.healthy);
      seen.nodes.push(n.id);
      places.set(key, seen);
    }
    const l = st.location;
    return { id: n.id, name: n.name, cluster: n.cluster, online: n.online, inSync: n.inSync, level, state: label, backends,
      location: l && (l.lat || l.lon) ? l : null, region: l?.region || "–", provider: l?.provider || "–",
      rps: n.online ? t.rps || 0 : 0, requests: t.requests || 0, p95: t.p95, errorRate: t.errorRate || 0,
      version: st.version || "–", seen: n.lastSeen, certificates: st.certificates || [] };
  });
  return { list, places: [...places.values()], backends: list.flatMap((n) => n.backends.map((b) => ({ ...b, node: n.name, cluster: n.cluster, online: n.online }))) };
}

const severity = { critical: "critical", warning: "warning", info: "info" };
const KINDS = { "node.offline": "Nó offline", "proxy.down": "Proxy parado", "config.error": "Erro de configuração", "backend.down": "Backend fora",
  "pool.down": "Pool sem backends", "traffic.anomaly": "Anomalia", "certificate.expiry": "Certificado", "errors.high": "Erros elevados",
  "scale.recommendation": "Capacidade", "quota.requests": "Cota" };
const alertRows = (list, resolved) => list.map((a) => [badge(severity[a.severity] || "info", KINDS[a.kind] || a.kind), a.target, a.message, when(resolved ? a.resolved : a.since)]);

const PAGES = {
  overview: {
    title: "Visão geral", live: true,
    load: async () => {
      const [analytics, nodes, alerts] = await Promise.all([api("/analytics", { range: state.range, cluster: state.cluster }), api("/nodes"), api("/alerts")]);
      return { analytics, nodes, alerts };
    },
    draw: (d) => {
      const a = d.analytics, t = a.totals, f = fleet(d);
      const online = f.list.filter((n) => n.online).length;
      // A backend counts once, however many nodes observe it.
      const known = new Map();
      for (const b of f.backends) {
        const key = [b.cluster, b.pool, b.name].join("/");
        known.set(key, known.get(key) || (b.online && b.healthy));
      }
      const up = [...known.values()].filter(Boolean).length;
      const critical = d.alerts.active.filter((x) => x.severity === "critical").length;
      return [
        h("div", { class: "tiles" },
          tile("Disponibilidade", pct(t.availability, 3), "respostas sem erro 5xx"),
          tile("Requisições no período", short(t.requests), short(t.rps) + " req/s agora"),
          tile("Latência p95", ms(t.p95), "p50 " + ms(t.p50) + " · p99 " + ms(t.p99)),
          tile("Taxa de erro", pct(t.errorRate), num(t.status5xx) + " respostas 5xx"),
          tile("Nós online", online + "/" + f.list.length, online === f.list.length ? "todos online" : "há nós offline", online === f.list.length ? "good" : "critical"),
          tile("Backends saudáveis", up + "/" + known.size, up === known.size ? "todos saudáveis" : "há backends fora", up === known.size ? "good" : "warning"),
          tile("Alertas ativos", num(d.alerts.active.length), critical ? critical + " crítico(s)" : "nenhum crítico", critical ? "critical" : "good"),
          tile("Dados enviados", bytes(t.bytesOut), bytes(t.bytesIn) + " recebidos")),
        panel("Mapa global", worldMap(f.list, f.places)),
        h("div", { class: "grid" }, charts.rps(a), charts.latency(a), charts.status(a),
          panel("Tráfego por região", barList(a.regions.map((r) => ({ label: r.name, value: r.requests, note: "p95 " + ms(r.p95) + " · erro " + pct(r.errorRate) })), short))),
        panel("Alertas ativos", table(["Tipo", "Alvo", "Detalhe", "Desde"], alertRows(d.alerts.active.slice(0, 8)), "Nenhum alerta ativo")),
      ];
    },
  },
  analytics: {
    title: "Análise de tráfego", live: true,
    load: async () => {
      const [analytics, nodes] = await Promise.all([api("/analytics", { range: state.range, cluster: state.cluster }), api("/nodes")]);
      return { analytics, nodes };
    },
    draw: (d) => {
      const a = d.analytics, t = a.totals, f = fleet(d);
      const bounds = a.latencyBounds;
      const labels = [...bounds.map((b, i) => (i ? bounds[i - 1] + "–" : "até ") + b + " ms"), "acima de " + bounds[bounds.length - 1] + " ms"];
      const shown = a.latency.map((v, i) => ({ label: labels[i], value: v })).filter((x) => x.value > 0);
      return [
        h("div", { class: "toolbar" }, h("button", { onclick: () => download("/reports/traffic.csv", { range: state.range, cluster: state.cluster }, "octohorse-" + state.range + ".csv") }, "Exportar CSV")),
        h("div", { class: "tiles" },
          tile("2xx", short(t.status2xx), "sucesso"), tile("3xx", short(t.status3xx), "redirecionamentos"),
          tile("4xx", short(t.status4xx), "erros do cliente"), tile("5xx", short(t.status5xx), "erros do servidor"),
          tile("Limitadas", short(t.rateLimited), "barradas por rate limit")),
        h("div", { class: "grid" }, charts.rps(a), charts.latency(a), charts.status(a), charts.bytes(a), charts.connections(a),
          panel("Distribuição de latência", barList(shown, short))),
        panel("Demanda e previsão por pool", table(["Cluster", "Pool", "Requisições", "Req/s", "Previsão", "Saudáveis", "Capacidade recomendada"],
          a.pools.map((p) => [p.cluster, p.name, num(p.requests), short(p.rps), short(p.forecast), p.healthy + "/" + p.backends,
            p.recommended ? badge(p.recommended > p.healthy ? "warning" : "good", p.recommended + " backends") : "sem meta (pool.autoscale)"]))),
        panel("Comparação entre nós", table(["Nó", "Região", "Provedor", "Requisições", "Req/s", "p95", "Erros 5xx"],
          f.list.map((n) => [n.name, n.region, n.provider, num(n.requests), short(n.rps), ms(n.p95), pct(n.errorRate)]))),
      ];
    },
  },
  infra: {
    title: "Infraestrutura", live: true,
    load: async () => {
      const [analytics, nodes, clusters] = await Promise.all([api("/analytics", { range: state.range, cluster: state.cluster }), api("/nodes"), api("/clusters")]);
      return { analytics, nodes, clusters };
    },
    draw: (d) => {
      const f = fleet(d);
      const certificates = f.list.flatMap((n) => n.certificates.map((c) => [n.name, c.listener, c.domains.join(", "), when(c.notAfter)]));
      return [
        panel("Nós", table(["Nome", "Cluster", "Região", "Estado", "Configuração", "Versão", "Último contato", ""], f.list.map((n) => [
          n.name, n.cluster, n.region, badge(n.level, n.state), badge(n.inSync ? "good" : "warning", n.inSync ? "atualizada" : "pendente"), n.version, when(n.seen),
          can("owner") ? h("button", { class: "danger", onclick: () => act(`Revogar o nó ${n.name}? Ele deixará de receber configurações.`, () => api("/nodes/" + encodeURIComponent(n.id), {}, { method: "DELETE" })) }, "Revogar") : "",
        ]), "Nenhum nó registrado: gere um token abaixo")),
        panel("Backends", table(["Nó", "Pool", "Backend", "Endereço", "Estado", "Peso", "Ativas", "Requisições", "Erros", "Latência"], f.backends.map((b) => [
          b.node, b.pool, b.name, b.address,
          !b.online ? badge("none", "desconhecido") : b.draining ? badge("info", "drenando") : badge(b.healthy ? "good" : "critical", b.healthy ? "saudável" : "fora"),
          b.suggestedWeight ? `${b.weight} (sugerido ${b.suggestedWeight})` : String(b.weight), num(b.activeRequests), num(b.requests), num(b.errors), b.latencyMs ? ms(b.latencyMs) : "–",
        ]))),
        panel("Certificados", table(["Nó", "Listener", "Domínios", "Expira em"], certificates, "Nenhum listener com TLS")),
        can("owner") ? tokenPanel(d.clusters) : null,
      ];
    },
  },
  config: {
    title: "Configuração",
    load: async () => {
      const clusters = await api("/clusters");
      const name = state.editing ?? (state.cluster || clusters[0]?.name || "");
      const current = clusters.some((c) => c.name === name) ? await api("/clusters/" + encodeURIComponent(name)) : null;
      return { clusters, current, name };
    },
    draw: (d) => {
      const name = h("input", { value: d.name, placeholder: "nome-do-cluster", "aria-label": "Nome do cluster" });
      const editor = h("textarea", { rows: 26, spellcheck: "false", "aria-label": "Configuração" });
      editor.value = d.current ? JSON.stringify(d.current.config, null, 2) : STARTER;
      const note = h("p", { class: "muted" }, d.current ? "Revisão atual " + d.current.revision + ". Aceita YAML ou JSON." : "Cluster novo. Aceita YAML ou JSON.");
      const save = () => act(null, async () => {
        const target = name.value.trim();
        const headers = d.current && target === d.current.name ? { "If-Match": d.current.revision } : {};
        await api("/clusters/" + encodeURIComponent(target) + "/config", {}, { method: "PUT", body: editor.value, headers });
        state.editing = target;
      }, "Configuração salva");
      return [
        h("div", { class: "toolbar" },
          d.clusters.map((c) => h("button", { class: c.name === d.name ? "active" : "", onclick: () => { state.editing = c.name; render(); } }, c.name)),
          h("button", { onclick: () => { state.editing = ""; render(); } }, "+ novo cluster")),
        panel("Documento", h("div", { class: "toolbar" }, name, can("operator") ? h("button", { class: "primary", onclick: save }, "Salvar e distribuir") : null,
          d.current && can("owner") ? h("button", { class: "danger", onclick: () => act(`Excluir o cluster ${d.current.name}?`, async () => { await api("/clusters/" + encodeURIComponent(d.current.name), {}, { method: "DELETE" }); state.editing = null; }) }, "Excluir") : null), note, editor),
        d.current ? panel("Histórico", table(["Revisão", "Autor", "Quando", ""], d.current.history.map((r, i) => [r.revision, r.author, when(r.at),
          i && can("operator") ? h("button", { onclick: () => act(`Voltar para a revisão ${r.revision}?`, () => api("/clusters/" + encodeURIComponent(d.current.name) + "/rollback", {}, { method: "POST", json: { revision: r.revision } })) }, "Restaurar") : i ? "" : badge("good", "atual")]))) : null,
      ];
    },
  },
  marketplace: {
    title: "Marketplace de extensões",
    load: async () => ({ items: await api("/marketplace"), clusters: await api("/clusters") }),
    draw: (d) => [h("div", { class: "cards" }, d.items.map((e) => {
      const cluster = h("input", { value: state.cluster || d.clusters[0]?.name || "producao", required: true });
      const inputs = (e.params || []).map((p) => ({ p, el: h("input", { value: p.default }) }));
      const preview = h("pre", { hidden: true });
      const send = (dry) => api("/marketplace/" + encodeURIComponent(e.id) + "/install", {}, { method: "POST",
        json: { cluster: cluster.value.trim(), preview: dry, params: Object.fromEntries(inputs.map((i) => [i.p.name, i.el.value])) } });
      return panel(e.name, h("span", { class: "tag" }, e.category), h("p", { class: "muted" }, e.description),
        h("details", {}, h("summary", {}, "Configurar"), h("label", {}, "Cluster", cluster), inputs.map((i) => h("label", {}, i.p.label, i.el)),
          h("div", { class: "toolbar" },
            h("button", { onclick: () => act(null, async () => { preview.textContent = (await send(true)).yaml; preview.hidden = false; }, "", false) }, "Pré-visualizar"),
            can("operator") ? h("button", { class: "primary", onclick: () => act(`Instalar "${e.name}" no cluster ${cluster.value}?`, () => send(false), "Extensão instalada") }, "Instalar") : null),
          preview));
    }))],
  },
  alerts: {
    title: "Alertas", live: true,
    load: async () => ({ alerts: await api("/alerts") }),
    draw: (d) => [
      panel("Ativos", table(["Tipo", "Alvo", "Detalhe", "Desde"], alertRows(d.alerts.active), "Nenhum alerta ativo")),
      panel("Resolvidos recentemente", table(["Tipo", "Alvo", "Detalhe", "Resolvido em"], alertRows(d.alerts.resolved, true))),
    ],
  },
  billing: {
    title: "Faturamento", role: "owner",
    load: async () => ({ billing: await api("/billing") }),
    draw: (d) => {
      const b = d.billing, plan = b.plans[b.plan];
      const months = Object.keys(b.usage).sort().slice(-12);
      const current = b.usage[new Date().toISOString().slice(0, 7)] || 0;
      const limit = (v) => (v ? num(v) : "ilimitado");
      return [
        h("div", { class: "tiles" },
          tile("Plano", b.plan, money(plan.priceCents, b.currency) + " por mês"),
          tile("Requisições no mês", short(current), plan.includedRequests ? "de " + short(plan.includedRequests) + " incluídas" : ""),
          tile("Estimativa do mês", money(b.estimate?.totalCents || 0, b.currency), "até agora"),
          tile("Limites", limit(plan.nodes) + " nós", limit(plan.clusters) + " clusters · " + limit(plan.backendsPerCluster) + " backends")),
        panel("Requisições por mês", barList(months.map((m) => ({ label: m, value: b.usage[m] })), short)),
        panel("Faturas", table(["Mês", "Plano", "Requisições", "Total", "Estado", ""], b.invoices.map((i) => [i.month, i.plan, num(i.requests), money(i.totalCents, i.currency),
          badge(i.status === "paid" ? "good" : i.status === "open" ? "warning" : "none", { paid: "paga", open: "em aberto", void: "cancelada" }[i.status] || i.status),
          i.status !== "open" ? "" : h("div", { class: "toolbar" },
            b.cardPayments ? h("button", { class: "primary", onclick: () => act(null, async () => { const r = await api(`/billing/invoices/${i.id}/checkout`, {}, { method: "POST" }); location.assign(r.url); }, "", false) }, "Pagar") : null,
            can("platform") ? h("button", { onclick: () => act("Marcar a fatura como paga?", () => api("/billing/invoices/" + i.id, {}, { method: "PUT", json: { status: "paid" } })) }, "Marcar paga") : null),
        ]), "Nenhuma fatura emitida")),
        can("platform") ? panel("Administração do plano", h("div", { class: "toolbar" }, Object.keys(b.plans).map((p) =>
          h("button", { class: p === b.plan ? "active" : "", onclick: () => act(`Mudar o plano para ${p}?`, () => api(`/orgs/${$("org").value}/plan`, {}, { method: "PUT", json: { plan: p } })) }, p)))) : null,
      ];
    },
  },
  admin: {
    title: "Administração", role: "owner",
    load: async () => ({ keys: await api("/keys"), audit: await api("/audit"), settings: await api("/settings"), orgs: can("platform") ? await api("/orgs") : [] }),
    draw: (d) => {
      const keyName = h("input", { placeholder: "nome-da-chave", "aria-label": "Nome da chave" });
      const role = h("select", { "aria-label": "Papel" }, ["viewer", "operator", "owner"].map((r) => h("option", { value: r }, r)));
      const webhook = h("input", { value: d.settings.webhookUrl, placeholder: "https://…", type: "url" });
      const email = h("input", { value: d.settings.billingEmail, type: "email" });
      const orgName = h("input", { placeholder: "nova-organizacao", "aria-label": "Nome da organização" });
      return [
        panel("Chaves de API", h("div", { class: "toolbar" }, keyName, role, h("button", { class: "primary", onclick: () => act(null, async () => {
          const r = await api("/keys", {}, { method: "POST", json: { name: keyName.value.trim(), role: role.value } });
          reveal("Nova chave (mostrada só uma vez)", r.secret);
        }) }, "Criar chave")),
          table(["Nome", "Papel", "Criada", ""], d.keys.map((k) => [k.name, k.role, when(k.created),
            h("button", { class: "danger", onclick: () => act(`Excluir a chave ${k.name}?`, () => api("/keys/" + k.id, {}, { method: "DELETE" })) }, "Excluir")]))),
        panel("Notificações e cobrança", h("label", {}, "Webhook de alertas (https)", webhook), h("label", {}, "E-mail de cobrança", email),
          h("button", { class: "primary", onclick: () => act(null, async () => {
            const r = await api("/settings", {}, { method: "PUT", json: { webhookUrl: webhook.value.trim(), billingEmail: email.value.trim() } });
            if (r.webhookSecret) reveal("Segredo de assinatura do webhook (mostrado só uma vez)", r.webhookSecret);
          }, "Preferências salvas") }, "Salvar")),
        can("platform") ? panel("Organizações", h("div", { class: "toolbar" }, orgName, h("button", { class: "primary", onclick: () => act(null, async () => {
          await api("/orgs", {}, { method: "POST", json: { name: orgName.value.trim(), plan: "free" } });
          await loadOrgs();
        }, "Organização criada") }, "Criar")), table(["Nome", "Plano", "Criada"], d.orgs.map((o) => [o.name, o.plan, when(o.created)]))) : null,
        panel("Auditoria", table(["Quando", "Quem", "Ação", "Alvo"], d.audit.slice(0, 60).map((e) => [when(e.at), e.actor, e.action, e.target]))),
      ];
    },
  },
};

const STARTER = `apiVersion: octohorse/v1
listeners:
  - {name: web, port: 8080}
routes:
  - {name: app, listener: web, pool: app}
pools:
  - name: app
    healthCheck: {path: /healthz}
    backends:
      - {name: app-1, address: "10.0.0.11:8080", location: {region: sa-east-1}}
`;

function tokenPanel(clusters) {
  const cluster = h("select", { "aria-label": "Cluster" }, clusters.map((c) => h("option", { value: c.name }, c.name)));
  return panel("Adicionar um nó", h("p", { class: "muted" }, "O token vale por uma hora e registra um único nó."),
    h("div", { class: "toolbar" }, cluster, h("button", { class: "primary", onclick: () => act(null, async () => {
      const r = await api("/clusters/" + encodeURIComponent(cluster.value) + "/tokens", {}, { method: "POST", json: {} });
      reveal("Execute no novo servidor", `OCTOHORSE_CONTROL=https://${location.hostname}:7444 OCTOHORSE_JOIN_TOKEN=${r.token} OCTOHORSE_REGION=sa-east-1 octohorse agent`);
    }, "", false) }, "Gerar token")));
}
