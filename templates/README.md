# templates

Modelos de configuração renderizados pelo `install.sh` (bootstrap) e pelo `openfwd` (a partir do banco).
Nenhum arquivo gerado deve ser editado à mão no appliance: a próxima aplicação o sobrescreve.

| Diretório | Destino no appliance |
|---|---|
| `apache/` | `/etc/apache2/sites-available/openfw.conf` |
| `systemd/` | `/etc/systemd/system/openfwd.service`, `openfw-web.service` |
| `postgresql/` | `pg_hba.conf`, `pg_ident.conf` |
| `keepalived/`, `conntrackd/` | HA (Fase 3) |
| `swanctl/`, `wireguard/`, `freeradius/` | VPN + AD (Fase 4) |
| `ulogd/` | NFLOG → JSON para o openfwd (Fase 5) |
