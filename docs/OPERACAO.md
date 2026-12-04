# Operação, escala e desempenho

## Medição local

Apple M1, Docker Desktop com 3 CPUs, gerador, proxy e backends na mesma máquina
virtual; 128 conexões; HTTP/1.1 sem TLS; respostas pequenas; 30 s.

| Cenário | Requisições/s | p50 | p99 | Erros |
|---|---|---|---|---|
| Através do OctoHorse, 1 worker do Envoy | 22.219 | 5,2 ms | 18,4 ms | 0 em 666.642 |
| Direto em um backend (teto do gerador) | 76.358 | 1,1 ms | 8,8 ms | 0 |

O proxy usava cerca de 95% de um núcleo e 48 MiB. Os números servem de linha de
base, não de capacidade de produção: o ambiente é compartilhado e virtualizado.

Nos testes ponta a ponta, ao matar um de dois backends sob carga, falharam de 2
a 6 requisições em cerca de 10 mil.

## O que "milhões de requisições" exige

- Por dia: 22 mil req/s sustentados já somam cerca de 1,9 bilhão.
- Por segundo: é preciso escalar horizontalmente, com vários nós, e medir no
  hardware real. Esta versão **não** foi testada nessa escala.

Como escalar:

1. Dar mais núcleos ao Envoy (`--concurrency 0` usa todos).
2. Adicionar nós idênticos no mesmo cluster do Control Plane.
3. Distribuir entre eles com DNS, balanceador L4 ou Anycast.
4. Ajustar `--max-connections`, `circuit`, limites de arquivos e
   `deploy/sysctl/90-octohorse.conf`.
5. Medir com gerador em máquinas separadas (`ohtool load`, `wrk2`, `k6`).

## Instalação sem Docker

Instalar o Envoy 1.39, copiar `bin/octohorse` para `/usr/local/bin`, criar o
usuário `octohorse` e usar `deploy/systemd/octohorse.service`.

## Opções do agent

| Opção / variável | Padrão |
|---|---|
| `--state` / `OCTOHORSE_STATE` | `/var/lib/octohorse` |
| `--run` / `OCTOHORSE_RUN` | `/run/octohorse` |
| `--metrics` / `OCTOHORSE_METRICS` | `127.0.0.1:9902` (`/metrics`, `/healthz`, `/readyz`) |
| `--envoy` / `OCTOHORSE_ENVOY` | `envoy` |
| `--concurrency` | todos os núcleos |
| `--max-connections` | 50000 |
| `--max-heap` | desativado |

## Limites do histórico

O Control Plane guarda uma amostra por nó e minuto, por 7 dias. No modo arquivo
tudo é reescrito a cada alteração administrativa: use PostgreSQL com mais que
poucos nós. Consultas de 7 dias com dezenas de nós leem centenas de milhares de
amostras; frotas grandes precisarão de agregação prévia ou de um banco de séries
temporais.

## Alertas sugeridos

- `octohorse_backend_healthy == 0`
- `octohorse_proxy_connected == 0`
- aumento de `octohorse_apply_failures_total`
- `octohorse_pool_error_anomaly == 1` (requer modo `shadow` ou `active`)
