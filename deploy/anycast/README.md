# Anycast

O mesmo endereço IP anunciado por BGP em vários locais leva cada usuário ao
local mais próximo. O OctoHorse não fornece o endereço: são necessários um
prefixo e um ASN próprios, ou um provedor que ofereça sessões BGP.

1. Adicione o endereço anycast à interface `lo` do servidor.
2. Ajuste `bird.conf` (valores marcados com `CHANGE`).
3. Execute `health.sh` como serviço: ele retira a rota quando o nó fica indisponível.

Sem BGP, use o DNS global (`octohorse dns`) para distribuir entre regiões.
