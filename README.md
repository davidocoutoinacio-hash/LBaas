# OctoHorse LBaaS

Load balancer como serviço, open source e self-hosted, escrito em Go, com o
[Envoy](https://www.envoyproxy.io/) como motor de tráfego.

> Estado: versão inicial (0.x). Testada localmente com Docker; ainda não foi
> usada em produção nem passou por auditoria externa de segurança.

## O que existe

| Área | Recursos |
|---|---|
| Tráfego | HTTP/1.1, HTTP/2, HTTP/3, WebSocket, TCP, UDP; round robin ponderado, least request, random, ring hash, maglev |
| Releases | divisão ponderada (canary, blue-green), roteamento por host, caminho e cabeçalho, sessões fixas |
| Disponibilidade | health checks ativos e passivos, failover, retries, circuit breaking, drain, rollback de configuração rejeitada |
| Segurança | TLS automático (ACME HTTP-01 e DNS-01 para wildcard), desafios compartilhados entre nós, rate limit, listas de IP |
| Inteligência | pesos adaptativos, previsão de demanda, anomalia de erros, recomendação de capacidade |
| Dashboard | mapa-múndi de nós e backends, painéis de tráfego, latência e erros, alertas, configuração, marketplace, faturamento |
| Plataforma | multi-tenant com RBAC, auditoria, quotas, faturas, pagamento opcional via Stripe, webhooks assinados, CSV |
| Global | DNS autoritativo com health check, geo-routing por CIDR ou base GeoIP, exemplo de Anycast |
| Integração | CLI, API REST (OpenAPI), SDKs Go, Python e TypeScript |
| Implantação | Docker, systemd, script de instalação, Kubernetes, Terraform (Hetzner) |
| Observabilidade | Prometheus, Grafana, alertas, traces OpenTelemetry |

## Começo rápido (um nó)

```bash
make up                      # balanceador + duas aplicações de exemplo
curl http://127.0.0.1:18080/
docker compose -f deploy/compose/compose.yaml exec lb octohorse status
```

Comandos dentro do nó:

```bash
octohorse backend add api api-01 10.0.0.2:8080
octohorse backend add api api-02 10.0.0.3:8080
octohorse route create api --pool api --host api.example.com
octohorse listener add secure --port 8443 --tls auto --domain api.example.com --email voce@example.com
octohorse route create api-tls --listener secure --pool api --host api.example.com
octohorse backend drain api api-01
```

Para o TLS automático, o domínio precisa apontar para o nó e a porta 80 pública
precisa chegar a um listener HTTP (na imagem Docker, publique `80:8080`).
Usar `tls.mode: auto` implica aceitar os termos da autoridade certificadora.

A configuração completa é declarativa: veja `deploy/compose/config.yaml` e use
`octohorse validate -f arquivo` e `octohorse apply -f arquivo`.
O arquivo de `--config` só é lido enquanto o nó não tem estado salvo.

## Vários nós (Control Plane)

```bash
POSTGRES_PASSWORD='troque' OCTOHORSE_NAMES=control.example.com \
  docker compose -f deploy/compose/control.yaml up -d --build
docker compose -f deploy/compose/control.yaml exec control cat /var/lib/octohorse/admin.key
docker compose -f deploy/compose/control.yaml exec control cat /var/lib/octohorse/ca.pem > ca.pem

export OCTOHORSE_URL=https://control.example.com:7443 OCTOHORSE_CA=ca.pem OCTOHORSE_KEY=ohk_...
octohorse remote org create minha-empresa --plan pro
export OCTOHORSE_ORG=org_...
octohorse remote apply producao -f octohorse.yaml
octohorse remote token producao
```

Em cada servidor:

```bash
OCTOHORSE_CONTROL=https://control.example.com:7444 OCTOHORSE_JOIN_TOKEN=oht_... octohorse agent
```

O dashboard fica em `https://control.example.com:7443/`. A porta 7443 é
publicada apenas em `127.0.0.1` no exemplo; use túnel SSH ou VPN.

## Dashboard e mapa

Cada nó informa onde está; backends podem declarar a posição na configuração:

```bash
octohorse agent --region sa-east-1 --provider hetzner      # região conhecida
octohorse agent --location "-23.55,-46.63"                 # ou coordenadas
```

```yaml
backends:
  - {name: api-1, address: "10.0.0.2:8080", location: {region: eu-central-1}}
```

As regiões conhecidas estão em `internal/geo/geo.go`. O histórico de métricas é
mantido por 7 dias, com resolução de um minuto.

## Recursos por configuração

```yaml
listeners:
  - name: secure
    protocol: https
    port: 443
    http3: true                       # também QUIC em 443/udp
    tls: {mode: auto, domains: ["*.example.com"]}   # wildcard exige --acme-dns
pools:
  - name: api
    autoscale: {targetRequestsPerSecond: 500, min: 2, max: 20}
    backends: [{name: a, address: "10.0.0.2:8080"}]
```

| Opção do agent | Efeito |
|---|---|
| `--acme-dns cloudflare` (com `CLOUDFLARE_API_TOKEN`) ou `exec:/caminho` | certificados wildcard |
| `--otlp coletor:4317 --trace-sample 1` | traces OpenTelemetry |

O `autoscale` só **recomenda** capacidade: o OctoHorse não cria servidores. A
recomendação chega à sua automação pelo webhook de alertas.

## Faturamento e pagamentos

Os preços em `internal/control/api.go` (`Plans`) são **valores de exemplo**:
defina os seus. Para cobrar com cartão, configure no Control Plane
`OCTOHORSE_STRIPE_SECRET_KEY`, `OCTOHORSE_STRIPE_WEBHOOK_SECRET` e
`OCTOHORSE_PUBLIC_URL`, e aponte o webhook do Stripe para
`/billing/stripe/webhook` (evento `checkout.session.completed`). Sem isso, as
faturas são baixadas manualmente. A moeda é definida por `--currency`.

## DNS global, monitoramento e implantação

```bash
octohorse dns -config deploy/examples/dns.yaml
GRAFANA_PASSWORD=troque docker compose -f deploy/monitoring/compose.yaml up -d
kubectl apply -k deploy/kubernetes
sudo deploy/install.sh                 # nó Linux com systemd (Envoy já instalado)
```

Veja também `deploy/terraform/hetzner`, `deploy/anycast` e `sdk/`.
As imagens `ghcr.io/davidocoutoinacio-hash/lbaas-*` usadas por Kubernetes e
Terraform só existem depois de publicar uma tag `v*` no GitHub.

## Desenvolvimento

```bash
make build   # binários em bin/
make test    # testes com detector de corrida
make e2e     # testes ponta a ponta com Envoy real (Docker)
make check   # formatação, vet, staticcheck, govulncheck
make bench   # teste de carga local
```

## Documentação

- [Arquitetura](docs/ARQUITETURA.md)
- [Segurança](docs/SEGURANCA.md)
- [Operação, escala e desempenho](docs/OPERACAO.md)
- [API do Control Plane](docs/API.md) e [OpenAPI](docs/openapi.yaml)

## O que falta: testes e dependências externas

O código está escrito; o que segue **ainda não foi verificado** no mundo real:

| Item | Precisa de |
|---|---|
| SSL automático com Let's Encrypt, wildcard via Cloudflare | domínio público e token (testado só com Pebble e API simulada) |
| Pagamento com cartão | conta Stripe (testado só com gateway simulado) |
| GeoIP no DNS | base `.mmdb` (testada só a lógica de regiões) |
| Kubernetes, Terraform, `install.sh`, pipeline de release | cluster, conta Hetzner, servidor Linux e repositório no GitHub |
| Grafana, Prometheus e coletor OpenTelemetry | execução dos serviços |
| Anycast | prefixo IP, ASN ou provedor com BGP |
| Escala de milhões de requisições por segundo | vários servidores e geradores de carga |
| Segurança | auditoria externa |

Não fazem parte do projeto: criação automática de servidores (só há
recomendação), instalação de extensões de terceiros (o marketplace é um catálogo
embutido de configurações) e DNSSEC.

## Licença

Apache 2.0.
