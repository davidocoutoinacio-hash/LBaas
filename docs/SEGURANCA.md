# Segurança

Este projeto ainda não passou por auditoria externa.

## Tráfego

| Risco | Medida |
|---|---|
| Falsificação de IP por `X-Forwarded-For` | `use_remote_address`; listas de acesso usam o endereço direto da conexão |
| Contorno de regras por caminho | normalização, junção de barras, rejeição de barras codificadas |
| Request smuggling | requisições ambíguas são recusadas pelo Envoy; cabeçalhos com `_` rejeitados |
| Clientes lentos e HTTP/2 abusivo | prazos de cabeçalho e ociosidade, limites de streams, janelas e buffers |
| Esgotamento | limite global de conexões, circuit breakers, rate limit, `--max-heap` |
| TLS fraco | mínimo TLS 1.2; SNI desconhecido é recusado |
| Backend impostor | TLS para backends verifica cadeia e nome |

Esses controles, exceto as ações de memória, são exercitados ou configurados nos
testes ponta a ponta com Envoy real.

## Nó

- Admin do Envoy, API local e xDS só em sockets Unix com modo `0600`.
- Métricas e saúde em porta própria, sem operações. Por padrão em `127.0.0.1`
  (a imagem Docker escuta em todas as interfaces do container). Não a exponha.
- Imagem roda sem root; o exemplo remove capabilities.
- Chaves privadas de certificados ficam no nó.

## Control Plane

- Chaves de API aleatórias de 256 bits; só o hash é guardado.
- Papéis `viewer`, `operator`, `owner` e `platform`; isolamento por organização.
- Bloqueio após 20 falhas de autenticação por minuto e origem. Usuários atrás do
  mesmo NAT compartilham esse limite.
- Registro de nó com token de uso único e expiração, que carrega a impressão
  digital da CA: o primeiro contato já é autenticado.
- Nós usam TLS 1.3 mútuo, certificados de 30 dias renovados automaticamente e
  revogação imediata.
- Auditoria das ações administrativas.
- Backends link-local, de metadados e loopback são recusados na API; o agent
  também descarta respostas de DNS link-local ou de metadados. Um hostname que
  resolva para loopback **não** é bloqueado.

## Recursos de plataforma

- Webhooks exigem https; o endereço é verificado após a resolução de DNS e
  redirecionamentos não são seguidos. Endereços privados só com
  `--allow-private-webhooks`.
- Dados de cartão nunca passam pelo OctoHorse. O webhook de pagamento exige
  assinatura válida e recente, e confere valor e moeda da fatura.
- Credenciais do gateway e do provedor de DNS vêm só de variáveis de ambiente.
- O coletor de traces é opção do nó: clientes não escolhem o destino.
- Desafios ACME compartilhados ficam restritos à organização e ao cluster; nós
  limitam consultas disparadas por requisições da internet.

## DNS

Responde só pela própria zona (sem recursão) e limita respostas UDP por rede de
origem para dificultar amplificação. Não há DNSSEC.

## O que o operador precisa fazer

1. Guardar a chave `admin.key` em um cofre e apagar o arquivo.
2. Fazer backup de `pki/ca.key`. Réplicas do Control Plane precisam
   compartilhar esse diretório. A chave fica sem senha em disco.
3. Não expor a porta 7443 à internet sem necessidade.
4. Usar TLS no PostgreSQL fora de uma rede privada.
5. Manter Go, Envoy e imagens atualizados (`make check` roda o `govulncheck`).

## Relato de vulnerabilidades

Antes de publicar o repositório, definir um canal privado de contato.
