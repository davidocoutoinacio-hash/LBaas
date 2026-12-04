# API do Control Plane

HTTPS com `Authorization: Bearer <chave>`. Chaves `platform` indicam a
organização com `?org=<id>`.

| Método e caminho | Papel mínimo | Descrição |
|---|---|---|
| `GET /healthz` | nenhum | saúde |
| `GET /api/v1/me` | viewer | identidade |
| `GET, POST /api/v1/orgs` | platform | organizações `{name, plan}` |
| `PUT /api/v1/orgs/{id}/plan` | platform | `{plan}` |
| `GET, POST /api/v1/keys` | owner | chaves `{name, role}`; o segredo aparece uma vez |
| `DELETE /api/v1/keys/{id}` | owner | revoga chave |
| `GET /api/v1/clusters` | viewer | lista |
| `GET /api/v1/clusters/{name}` | viewer | configuração e histórico |
| `PUT /api/v1/clusters/{name}/config` | operator | YAML ou JSON; `If-Match: <revisão>` opcional |
| `POST /api/v1/clusters/{name}/rollback` | operator | `{revision}` |
| `DELETE /api/v1/clusters/{name}` | owner | exige cluster sem nós |
| `POST /api/v1/clusters/{name}/tokens` | owner | token de registro `{ttlSeconds}` |
| `GET /api/v1/nodes` | viewer | estado dos nós |
| `DELETE /api/v1/nodes/{id}` | owner | revoga nó |
| `GET /api/v1/audit` | owner | últimas 200 ações |
| `GET /api/v1/usage` | viewer | plano, limites e requisições por mês |
| `GET /api/v1/analytics` | viewer | séries e agregados; `?range=15m\|1h\|24h\|7d&cluster=` |
| `GET /api/v1/reports/traffic.csv` | viewer | mesmo período em CSV |
| `GET /api/v1/alerts` | viewer | alertas ativos e resolvidos |
| `GET, PUT /api/v1/settings` | owner | `{webhookUrl, billingEmail}`; o segredo do webhook aparece uma vez |
| `GET /api/v1/billing` | owner | plano, estimativa e faturas |
| `POST /api/v1/billing/close?month=AAAA-MM` | platform | emite faturas de mês encerrado |
| `PUT /api/v1/billing/invoices/{id}` | platform | `{status: paid\|void}` |
| `POST /api/v1/billing/invoices/{id}/checkout` | owner | pagamento com cartão (Stripe) |
| `POST /billing/stripe/webhook` | assinatura | confirmação do gateway |
| `GET /api/v1/marketplace` | viewer | extensões |
| `POST /api/v1/marketplace/{id}/install` | operator | `{cluster, params, preview}` |

Erros: `{"error": "..."}`. `402` indica limite do plano.

| Plano | Clusters | Nós | Backends por cluster |
|---|---|---|---|
| free | 2 | 3 | 20 |
| pro | 20 | 50 | 500 |
| enterprise | sem limite | sem limite | sem limite |

## Webhook de alertas

`POST` com `{"event": "alert.opened"|"alert.resolved", "alert": {...}}` e o
cabeçalho `OctoHorse-Signature: t=<unix>,v1=<hex>`, onde `v1` é o HMAC-SHA256 de
`<t>.<corpo>` com o segredo da organização. Recuse carimbos antigos. Há uma
tentativa de entrega; o estado atual fica em `GET /api/v1/alerts`.

Tipos: `node.offline`, `proxy.down`, `config.error`, `backend.down`,
`pool.down`, `traffic.anomaly`, `certificate.expiry`, `errors.high`,
`scale.recommendation`, `quota.requests`.

A especificação completa está em [openapi.yaml](openapi.yaml).
