# SDKs

| Linguagem | Local |
|---|---|
| Go | `pkg/client` |
| Python (3.9+, sem dependências) | `sdk/python/octohorse.py` |
| TypeScript (Node 20+) | `sdk/typescript/octohorse.ts` |

```python
from octohorse import Client
c = Client("https://control.example.com:7443", "ohk_...", ca_file="ca.pem")
c.apply("producao", open("octohorse.yaml").read())
```

Com uma autoridade privada, no Node use `NODE_EXTRA_CA_CERTS=ca.pem`.
A especificação completa está em `docs/openapi.yaml`.
