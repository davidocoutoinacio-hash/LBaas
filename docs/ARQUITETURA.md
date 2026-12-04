# OctoHorse LBaaS: arquitetura

## Visão geral

```text
          Control Plane (opcional)            DNS global (opcional)
          API + dashboard :7443               responde com nós saudáveis
          nós (mTLS)      :7444
                 ^
                 |  conexão iniciada pelo nó
  +--------------|-----------------------------------+
  | Nó           v                                   |
  |  CLI --> octohorse agent                         |
  |            | valida, resolve nomes, persiste     |
  |            v xDS (ADS) em socket Unix            |
  |          Envoy  --------------> backends         |
  +--------------------------------------------------+
```

## Princípios

1. O tráfego nunca passa pelo Control Plane.
2. O nó continua atendendo, e reinicia, com o último estado aceito.
3. Nó isolado e nó gerenciado usam o mesmo binário e o mesmo modelo.
4. O Envoy encaminha o tráfego; o Go cuida de configuração, decisão e gestão.

## Componentes

| Pacote | Responsabilidade |
|---|---|
| `internal/model` | modelo declarativo, padrões e validação |
| `internal/xds` | tradução para recursos do Envoy; servidor ADS com ACK/NACK |
| `internal/envoy` | bootstrap, supervisão do processo e leitura da API admin |
| `internal/agent` | ciclo de aplicação, resolução de nomes, API local, métricas |
| `internal/certs` | certificados: arquivos, autoassinados e ACME |
| `internal/adaptive` | pesos adaptativos, previsão e anomalias |
| `internal/control` | API multi-tenant, registro de nós, dashboard |
| `internal/link` | lado do nó: registro, sincronização, renovação |
| `internal/pki` | autoridade certificadora interna |
| `internal/store` | persistência em arquivo ou PostgreSQL |
| `internal/dns` | DNS autoritativo para balanceamento global |
| `internal/geo` | posição de nós e backends no mapa |
| `pkg/client` | SDK Go da API |

## Ciclo de uma mudança

1. Validar o documento (campos desconhecidos são erro).
2. Gerar o snapshot, versionado por tipo de recurso a partir do conteúdo.
3. Publicar e aguardar o Envoy confirmar.
4. Rejeição ou silêncio: restaurar o snapshot anterior e devolver o erro.
5. Só então gravar em disco, de forma atômica.

Mudar apenas pesos reenvia apenas endpoints: listeners e clusters ficam intactos.

## Resolução de nomes

O agent resolve os hostnames dos backends e entrega IPs ao Envoy. Se o DNS
falhar, o último resultado é mantido. Endereços link-local, de metadados,
multicast e não especificados são descartados.

## Adaptive Traffic Intelligence

A cada intervalo, por backend saudável:

```text
nota = (capacidade^0,2 * latência^0,4 * sucesso^0,4)
latência = (menor + 10 ms) / (própria + 10 ms)
```

A média geométrica impede que um fator ruim seja compensado pelos outros. A nota
é suavizada (média móvel exponencial) e o peso muda com histerese, passo máximo
de 20% e piso de 10% do peso configurado. Sem métricas, o peso volta ao
configurado. A saúde é filtro: quem decide excluir um backend é o Envoy.

`adaptive.mode: shadow` calcula e mostra em `status --json`
(`suggestedWeight`) sem aplicar. É o modo recomendado antes de ativar: o ganho
sobre `least_request` ainda não foi demonstrado com tráfego real.

A latência é medida por sondas do agent, não pelas requisições dos usuários.

## Telemetria e dashboard

Cada nó envia a cada 10 s contadores acumulados do Envoy (classes de resposta,
histograma de latência, bytes). O Control Plane grava a diferença em amostras de
um minuto e calcula percentis, disponibilidade, previsão e alertas. O dashboard
é HTML, JavaScript e SVG sem dependências, embutido no binário e compatível com
uma política CSP restrita. Os contornos do mapa vêm do Natural Earth (domínio
público), pelo pacote `world-atlas` 2.0.2.

## Decisões

| Decisão | Motivo |
|---|---|
| Envoy como Data Plane | maturidade e desempenho |
| HTTPS + JSON com long polling entre nó e Control Plane | mesmo mTLS, sem geração de código; gRPC fica só no xDS |
| Estado do Control Plane em um documento (arquivo ou JSONB) | simples e transacional; limita a escala de administração |
| Sem Redis, NATS ou Kubernetes | nenhum requisito atual pede |

## Limites conhecidos

- Um nó é ponto único de falha para o tráfego que recebe. Use dois ou mais.
- Circuit breakers e rate limit valem por nó, não para o conjunto.
- A cada gravação o Control Plane reescreve o documento de estado; para
  milhares de clusters será preciso normalizar o esquema.
- Em clusters, cada nó emite o próprio certificado; os desafios HTTP-01 são
  compartilhados pelo Control Plane. Muitos nós podem atingir limites da CA.
- O proxy UDP usa um campo que o Envoy marca como obsoleto, porque o substituto
  ainda é experimental. Ao remover listeners UDP, o Envoy 1.39 registra um
  `envoy_bug` não fatal.
