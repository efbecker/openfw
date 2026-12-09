# openfwd

Daemon privilegiado (systemd, root com hardening). Lê o estado confirmado no PostgreSQL
e o materializa no sistema operacional de forma atômica. Implementação: Fase 2.

| Módulo | Responsabilidade |
|---|---|
| `openfwd/compiler/` | snapshot JSONB → `ipset restore` + `iptables-restore` (v4/v6), cadeias `OFW-*` |
| `openfwd/ha/` | keepalived/conntrackd, canal peer mTLS, promoção/failover, hash de sincronismo |
| `openfwd/vpn/` | render do swanctl e WireGuard, `wg syncconf`, updown dos grupos |
| `openfwd/ad/` | LDAPS, cache de grupos, sincronização WireGuard x AD |
| `openfwd/certs/` | PKI interna, import de .pfx, ACME (certbot), cifragem com a master key |
| `openfwd/updates/` | releases do GitHub, verificação de assinatura, rolling update |
| `openfwd/telemetry/` | eventos do ulogd2 (NFLOG), GeoIP, agregação e stream para o web |

Veja [docs/architecture.md](../docs/architecture.md).
