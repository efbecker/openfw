# OpenFW

Firewall appliance open-source para **Debian 13+**: painel web completo e motor de automação
para `iptables` (backend `iptables-nft`) + `ipset`, com HA ativo-passivo, VPNs IPsec/WireGuard
integradas ao Active Directory, observabilidade de NOC e updates via GitHub.

> **Status:** Fase 1 (fundação). Arquitetura, schema do banco e instalador base estão prontos.
> Daemon (`openfwd`) e painel web vêm nas próximas fases.

## Instalação

```bash
curl -fsSL https://raw.githubusercontent.com/efbecker/openfw/main/install.sh | sudo bash
```

O assistente detecta as NICs e valida a topologia:

| Modo | Interfaces mínimas | Papéis |
|---|---|---|
| Standalone | 2 | WAN, LAN (+ MGMT/DMZ opcionais) |
| HA (ativo-passivo) | 3 | WAN, LAN, HA/SYNC (+ MGMT/DMZ opcionais) |

Instalação não interativa: veja as variáveis `OPENFW_*` no cabeçalho de [`install.sh`](install.sh).

## Arquitetura em uma linha

`Apache2 (TLS)` → `openfw-web` (FastAPI, sem root) → **PostgreSQL** (fonte única da verdade) →
`openfwd` (daemon privilegiado) → `iptables-restore`/`ipset`, strongSwan, WireGuard, keepalived, conntrackd.

Detalhes, diagramas e decisões: [docs/architecture.md](docs/architecture.md).

## Estrutura do repositório

```
install.sh                  instalador via curl (idempotente, assistente de rede)
installer/                  scripts auxiliares do instalador/updater (migrate.sh)
migrations/                 schema PostgreSQL versionado (NNNN_*.sql)
daemon/openfwd/             daemon privilegiado
  compiler/                   snapshot → ipset + iptables-restore (atômico)
  ha/                         keepalived, conntrackd, promoção, hash de sincronismo
  vpn/                        strongSwan (swanctl) e WireGuard
  ad/                         LDAPS, grupos, sync WireGuard x AD
  certs/                      PKI interna, ACME, cifragem de segredos
  updates/                    releases GitHub, rolling update HA-aware
  telemetry/                  NFLOG/ulogd2, GeoIP, agregados, stream
web/openfw_web/             backend FastAPI + UI
  api/  auth/  portal/        API REST, login/RBAC/TOTP, portal WireGuard
  templates/  static/         Jinja2 + HTMX/Alpine/MapLibre vendorizados
templates/                  modelos de config (apache, systemd, postgresql, keepalived, ...)
docs/                       documentação
tests/                      sql/, installer/, daemon/, web/
packaging/                  (futuro) pacote .deb, assinatura de releases
```

## Roadmap

| Fase | Entrega |
|---|---|
| 1 | Arquitetura, schema SQL, instalador base (esta) |
| 2 | `openfwd` (compilador iptables/ipset, apply atômico, Dead Man's Switch) + API/painel de regras, NAT e aliases |
| 3 | HA: keepalived, conntrackd, replicação PostgreSQL, failover manual, modo manutenção |
| 4 | VPN: IPsec IKEv2 + WireGuard, AD (LDAPS/FreeRADIUS), portal de autoatendimento |
| 5 | NOC: Live Attack Map, telemetria, métricas para Zabbix/SNMP |
| 6 | Certificados/ACME, branding, updates via GitHub com rolling update |

## Testes

```bash
# Schema: aplicar migrations num PostgreSQL de teste e rodar o smoke test
installer/migrate.sh migrations/
psql -d openfw -f tests/sql/schema_smoke.sql     # deve imprimir "schema_smoke: OK"

# Shell
shellcheck install.sh installer/*.sh
```
