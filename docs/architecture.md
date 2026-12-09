# OpenFW: arquitetura (Fase 1)

Este documento define a fundação técnica do OpenFW: componentes, fronteiras de
privilégio, fluxo de dados, modelo de HA e decisões de stack. Ele é a referência
para as próximas fases (geração do daemon, da API e da UI).

## 1. Decisões de stack

| Camada | Escolha | Por quê |
|---|---|---|
| SO | Debian 13 (trixie)+ | `iptables` já usa o backend `iptables-nft` por padrão; kernel com WireGuard nativo. |
| Web | Apache2 (`mod_ssl`, `mod_headers`, `mod_proxy`, `mod_proxy_http`, `mod_proxy_wstunnel`) | Exigido. Termina TLS, aplica headers de segurança e faz proxy reverso para o backend em `127.0.0.1`. |
| Backend web/API | Python 3 + FastAPI + Uvicorn, rodando como usuário `openfw-web` (sem root) | Tudo empacotado no Debian (`python3-fastapi`, `python3-uvicorn`, `python3-psycopg`, `python3-ldap3`, `python3-pyotp`, `python3-argon2`, `python3-qrcode`), então recebe atualizações de segurança via `apt`, sem `pip`. |
| Frontend | HTML renderizado no servidor (Jinja2) + HTMX + Alpine.js + MapLibre/ECharts **vendorizados** | Sem build Node no appliance; CSP estrita (`script-src 'self'`); funciona offline. |
| Daemon | `openfwd` em Python 3 (asyncio), unit systemd com hardening | Reaproveita os modelos/serialização do backend e roda com root apenas onde precisa. |
| Banco | PostgreSQL (17 no trixie) | Fonte única da verdade; streaming replication nativa para HA. |
| Firewall | `iptables-nft` + `ipset` + `iptables-restore` | Exigido. Aplicação atômica por tabela. |
| Logs de bloqueio | `NFLOG` → `ulogd2` → socket local → `openfwd` | Eventos estruturados sem parsear `dmesg`/syslog. |
| GeoIP | DB-IP Lite (padrão, CC-BY, sem cadastro) ou MaxMind GeoLite2 (exige license key) via `python3-maxminddb` | Base local; nenhuma consulta externa por evento. |
| VPN | strongSwan (`swanctl`, IKEv2, `charon-systemd`) e WireGuard (kernel) | Exigido. |
| AD | LDAPS direto (`ldap3`) e FreeRADIUS (para EAP-MSCHAPv2 com NTLM via `ntlm_auth`/winbind) | EAP-MSCHAPv2 precisa do hash NT, que só o AD valida: o caminho suportado é strongSwan `eap-radius` → FreeRADIUS → AD. |
| HA | `keepalived` (VRRP) + `conntrackd` + replicação física do PostgreSQL | Exigido. |
| ACME | `certbot` (+ `python3-certbot-dns-cloudflare`) | Exigido. |

> A lista exata de pacotes do `install.sh` precisa ser validada numa VM Debian 13
> limpa antes da primeira release (o ambiente onde este documento foi escrito não
> tinha acesso ao mirror do Debian).

## 2. Componentes e fronteiras de privilégio

```mermaid
flowchart LR
    subgraph Browser
        UI[Painel web / Portal VPN]
    end

    subgraph Appliance["Nó OpenFW (Debian 13)"]
        A["Apache2 :443<br/>TLS + headers + proxy"]
        W["openfw-web (FastAPI)<br/>user: openfw-web"]
        DB[("PostgreSQL<br/>schema openfw")]
        D["openfwd (systemd)<br/>root + hardening"]
        U["ulogd2<br/>NFLOG"]
        subgraph Kernel["Kernel / serviços do SO"]
            IPT["iptables-nft + ipset"]
            SW["strongSwan (swanctl)"]
            WG["WireGuard"]
            KA["keepalived"]
            CT["conntrackd"]
            AP["Apache vhost / certificados"]
        end
    end

    UI -- HTTPS --> A -- "HTTP 127.0.0.1:8080<br/>+ WebSocket/SSE" --> W
    W -- "SQL (peer auth, socket Unix)" --> DB
    W -- "comandos autenticados<br/>/run/openfw/openfwd.sock" --> D
    D -- "SQL (LISTEN/NOTIFY + leitura)" --> DB
    D -- "iptables-restore / ipset restore" --> IPT
    D -- "swanctl --load-all / vici" --> SW
    D -- "wg syncconf" --> WG
    D -- "render + reload" --> KA & CT & AP
    U -- "eventos JSON (socket Unix)" --> D
    D -- "stream de eventos" --> W
```

### 2.1 Quem pode o quê

| Processo | Usuário SO | Pode | Não pode |
|---|---|---|---|
| Apache2 | `www-data` | Ler cert/chave do painel (`/etc/openfw/tls/`, grupo `ssl-cert`) e fazer proxy para `127.0.0.1:8080` | Falar com o banco ou com o daemon |
| `openfw-web` | `openfw-web` (sem shell, sem sudo) | Ler e escrever a *working copy* no banco (role `openfw_app`), criar revisões e jobs, enviar comandos ao `openfwd` | Executar comandos privilegiados, ler a master key, alterar ou apagar auditoria |
| `openfwd` | `root`, com `CapabilityBoundingSet`, `ProtectSystem=strict`, `ReadWritePaths` explícitos e `NoNewPrivileges` | Aplicar configuração no SO, decifrar segredos (master key), atualizar estado de jobs | Aceitar comandos de qualquer UID que não seja `openfw-web` ou `root` |
| PostgreSQL | `postgres` | Guardar o estado | Escutar fora de `localhost`, exceto no IP HA/SYNC para replicação com TLS |

### 2.2 Canal web → daemon (`/run/openfw/openfwd.sock`)

* Socket Unix `0660 root:openfw-web`; o daemon confere `SO_PEERCRED` (UID/GID do chamador).
* Protocolo: JSON por linha, com `request_id`. Cada comando carrega o `user_id` do ator **e** um HMAC
  sobre o corpo, calculado com `/etc/openfw/secrets/ipc.key` (`0640 root:openfw-web`). Isso dá defesa em
  profundidade se outro processo conseguir o GID.
* O socket transporta só intenções e identificadores, por exemplo `{"cmd": "apply", "job_id": 812}`.
  O daemon relê do banco o que vai aplicar. Payload de configuração nunca passa pelo socket, então o
  banco continua sendo a única fonte da verdade.
* Comandos da Fase 2: `apply`, `confirm`, `rollback`, `status`, `ha.failover`, `ha.maintenance`,
  `crypto.encrypt`, `crypto.render_wg_profile`, `cert.import_pfx`, `ad.test`, `update.check`, `update.start`.

### 2.3 Segredos

* `/etc/openfw/secrets/master.key` (`0600 root`): chave AES-256-GCM. Só o `openfwd` a lê.
* Toda coluna `*_enc` no banco é `nonce || ciphertext || tag`, cifrada pelo daemon. Quando o backend
  precisa cifrar algo (senha de bind do AD, PSK, upload de `.pfx`), ele envia o valor ao daemon pelo
  socket e grava só o resultado cifrado. Texto claro nunca vai para o banco, para os logs nem para a auditoria.
* Em HA a mesma master key é copiada para o Backup no pareamento, pelo canal mTLS da interface HA/SYNC,
  então o Standby consegue decifrar o que chega por replicação.

## 3. Fluxo de dados: alterar e aplicar regras

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant W as openfw-web
    participant DB as PostgreSQL
    participant D as openfwd
    participant K as iptables/ipset

    Admin->>W: Edita regra (working copy)
    W->>DB: BEGIN; SET LOCAL openfw.actor_*; UPDATE fw_rule; COMMIT
    Note over DB: trigger grava audit_log (diff) e marca has_pending_changes
    Admin->>W: "Aplicar" (timer 60s)
    W->>DB: INSERT config_revision (snapshot JSONB + sha256 + diff vs parent)
    W->>DB: INSERT apply_job (deadman_seconds=60)
    DB-->>D: NOTIFY openfwd_jobs
    D->>DB: lê snapshot da revisão
    D->>D: compila → ipset.save + rules.v4 + rules.v6
    D->>K: ipset restore -! (sets temporários + swap)
    D->>K: iptables-restore --test
    alt teste falhou
        D->>DB: job=failed, revision=failed (nada foi alterado)
    else teste ok
        D->>DB: salva snapshot do estado atual (iptables-save) como fallback local
        D->>K: iptables-restore (atômico por tabela)
        D->>DB: job=awaiting_confirmation, deadline_at=now()+60s
        W-->>Admin: Banner com contagem regressiva + botão "Confirmar conectividade"
        alt Admin confirma antes do prazo
            Admin->>W: Confirmar (nova requisição HTTP, prova que o painel ainda alcança o firewall)
            W->>DB: job=confirmed
            D->>DB: revision=confirmed, is_last_known_good=true
        else Prazo expira
            D->>K: restaura a revisão is_last_known_good
            D->>DB: job=reverted, revision=rolled_back
        end
    end
```

Detalhes importantes:

* **Atomicidade.** O `iptables-restore` troca cada tabela (`filter`, `nat`, `mangle`, `raw`) numa única
  transação do kernel. Os ipsets são carregados com nomes temporários e trocados com `ipset swap` antes
  das regras, então nenhuma regra fica apontando para um set inexistente.
* **Cadeias próprias.** O compilador gera cadeias com prefixo `OFW-` (`OFW-INPUT`, `OFW-FWD-WAN-LAN`,
  `OFW-GEOIP`, `OFW-PORTSCAN`, `OFW-RATELIMIT`...). Regras fixas anti-lockout sempre vêm antes das
  regras do usuário: aceitar `ESTABLISHED,RELATED`, liberar o painel e o SSH na interface de gerência,
  VRRP/conntrackd/PostgreSQL na HA/SYNC, e o loopback.
* **Dead Man's Switch resistente a reboot.** O `deadline_at` está no banco. Se o daemon reiniciar no meio
  da janela, ele retoma o timer na subida e reverte se o prazo já passou. O boot sempre aplica a revisão
  `is_last_known_good`, nunca uma que estava aguardando confirmação.
* **Port scan.** A detecção usa `-m recent`/`hashlimit` numa cadeia `OFW-PORTSCAN`: ao exceder N portas
  distintas em uma janela, o IP entra no ipset `ofw_portscan` com `timeout`, e esse ipset é bloqueado
  no topo de `INPUT`/`FORWARD`.
* **GeoIP.** O `openfwd` gera, a partir da base local, um ipset `hash:net` por país usado, e atualiza
  semanalmente com `ipset swap`, sem recompilar as regras.

## 4. Observabilidade (NOC)

```mermaid
flowchart LR
    K["Kernel<br/>-j NFLOG --nflog-group 10/11"] --> U[ulogd2]
    U -- "JSON (socket Unix)" --> D[openfwd: collector]
    D -- "GeoIP local" --> D
    D -- "fan-out em memória" --> W["openfw-web<br/>/api/v1/stream (SSE)"]
    D -- "agregado por minuto" --> DB[(fw_block_stat)]
    W --> M["Live Attack Map<br/>(MapLibre)"]
    D -- "/proc, /sys/class/net, conntrack -C, swanctl --list-sas, wg show" --> W
    W --> R["/api/v1/metrics (token read-only)<br/>/metrics (formato Prometheus)"]
    R --> Z["Zabbix / SNMP (snmpd extend)"]
```

* Eventos brutos nunca são gravados linha a linha no PostgreSQL. Um ataque volumétrico encheria o WAL e
  saturaria a replicação para o Standby. Só agregados por minuto vão para a tabela particionada
  `fw_block_stat`, com retenção configurável.
* O mapa ao vivo recebe eventos amostrados (limitados a N/s por cliente) via SSE. Apache encaminha SSE e
  WebSocket sem buffering.
* Para Zabbix: template com HTTP agent consumindo `/api/v1/metrics`. Para SNMP: `snmpd` com `extend`
  chamando um script read-only que consulta a mesma API local.

## 5. Alta disponibilidade (ativo-passivo)

```mermaid
flowchart TB
    subgraph M["Nó 1: MASTER"]
        KA1[keepalived MASTER] --- VIP1["VIP WAN + VIP LAN"]
        PG1[("PostgreSQL primary")]
        D1[openfwd]
        CT1[conntrackd]
    end
    subgraph B["Nó 2: BACKUP"]
        KA2[keepalived BACKUP]
        PG2[("PostgreSQL hot standby<br/>read-only")]
        D2["openfwd: pré-compila<br/>a cada nova revisão"]
        CT2[conntrackd]
    end
    KA1 <-- "VRRP unicast (WAN/LAN)" --> KA2
    CT1 <-- "FTFW (HA/SYNC)" --> CT2
    PG1 -- "streaming replication + TLS (HA/SYNC)" --> PG2
    D1 <-- "canal peer mTLS :9443 (HA/SYNC)<br/>status, hash, failover controlado" --> D2
```

* **Interface HA/SYNC dedicada** (`/30` ponto a ponto ou VLAN isolada). Carrega conntrackd, replicação
  do PostgreSQL (TLS com certificados da CA interna, `hostssl` restrito ao IP do par no `pg_hba.conf`) e
  o canal peer do `openfwd`. VRRP roda nas interfaces WAN/LAN em modo unicast, que funciona em redes
  que bloqueiam multicast.
* **`vrrp_script`** checa os links WAN/LAN, `systemctl is-active conntrackd`, e o health endpoint do
  `openfwd` (que inclui "regras aplicadas = revisão esperada"). Falha baixa a prioridade e faz o par
  assumir.
* **Promoção.** O `notify_master` do keepalived chama `openfwd ha promote`, que:
  1. Promove o PostgreSQL local (`pg_promote()`).
  2. Aplica a revisão `is_last_known_good` já pré-compilada (o hash já foi validado).
  3. Faz `conntrackd -c` (commit da cache externa) e `-f` (flush), depois `-R` (resync).
  4. Sobe VIPs, rotas, IPsec e WireGuard.
  5. Agenda o antigo Master como standby (`pg_rewind` + `standby.signal`) quando ele voltar. O
     `preempt` é desligado por padrão, para evitar flapping.
* **Standby somente leitura.** O nó Standby não consegue escrever no banco (é hot standby). Por isso:
  * Sessões de login são tokens assinados stateless (com `app_user.session_epoch` para revogação).
  * O painel detecta `pg_is_in_recovery()` e mostra a faixa fixa **"Modo Standby (Somente Leitura)"**
    com link para `ha_node.mgmt_url` do Master. Todo método HTTP que não seja `GET` retorna `409`.
  * `NOTIFY` não chega a réplicas: o `openfwd` do Standby faz polling da revisão mais recente
    (`pg_last_wal_replay_lsn()` a cada 2 s) e pré-compila regras, VPNs e certificados.
* **Hash de sincronismo.** Cada nó publica pelo canal peer `{revision_id, snapshot_sha256,
  compiled_sha256, wal_lsn, lag}`. O painel mostra os dois lados e alerta em divergência
  (`ha_event.sync_hash_mismatch`).
* **Failover manual** = `openfwd ha failover` no Master: baixa a própria prioridade VRRP, espera o par
  assumir e confirma. **Modo Manutenção** = `ha_cluster.maintenance_mode`, que congela o failover
  automático (o `vrrp_script` passa a retornar sucesso fixo no nó em manutenção).

## 6. VPN + Active Directory

* **IPsec IKEv2 (swanctl).** O `openfwd` renderiza `/etc/swanctl/conf.d/openfw.conf` a partir de
  `ipsec_connection`/`ipsec_child` e carrega via `swanctl --load-all`. Road Warrior:
  * EAP-MSCHAPv2: strongSwan `eap-radius` → FreeRADIUS local (`127.0.0.1`) → AD (winbind/`ntlm_auth`).
    O FreeRADIUS devolve o atributo `Class`/`Filter-Id` com o grupo do AD. O plugin `attr`/`eap-radius`
    escolhe o pool, e um `updown` script coloca o IP virtual no ipset do alias dinâmico do grupo
    (`vpn_group_policy.member_alias_id`).
  * EAP-TLS: certificado de usuário emitido pela CA interna, com o grupo resolvido via LDAPS pelo UPN do certificado.
* **WireGuard.** O `openfwd` renderiza a interface e os peers e aplica com `wg syncconf` (sem derrubar
  túneis). O IP de cada peer vem do pool do grupo de maior prioridade do usuário.
* **Portal de autoatendimento.** Rota `/portal`, separada do painel admin. Faz login LDAPS e verifica se o usuário
  está em `wg_interface.self_service_group_id`. Gera o par de chaves no servidor (ou aceita uma chave
  pública enviada pelo usuário), renderiza `.conf` e QR Code, e respeita `max_peers_per_user`.
* **Sincronização com o AD** (a cada `ad.sync_interval_minutes`, só no Master). Para cada peer `kind=user`,
  busca pelo `objectGUID`. Se a conta sumiu, se `userAccountControl` tem `ACCOUNTDISABLE`, ou se o
  usuário saiu do grupo, o peer é desabilitado com o motivo correspondente. O `wg syncconf` remove o
  peer e um `conntrack -D` derruba as sessões ativas. O resultado vai para `wg_ad_sync_run`.
* **Múltiplos DCs.** `directory_server.priority` define a ordem de failover. A UI tem "Testar conexão"
  (bind + busca + validação da CA) e um navegador de grupos.

## 7. Certificados e FQDN

* Mudar `system.fqdn` gera um novo vhost do Apache a partir do template, roda `apachectl configtest` e
  faz `reload` (com rollback do arquivo se o teste falhar).
* ACME via `certbot certonly` (HTTP-01 pelo próprio Apache em `/.well-known/acme-challenge/`, ou DNS-01
  com plugin). O deploy-hook chama `openfwd cert import`, que grava o certificado cifrado no banco. O banco
  é a fonte da verdade: o Standby recebe por replicação e, se promovido, regenera a configuração de
  renovação do certbot a partir de `certificate` + `acme_account`.
* A CA interna (`certificate_authority.is_internal`) emite certificados para IPsec (servidor e EAP-TLS),
  para o canal peer do HA e para a replicação do PostgreSQL.

## 8. Updates via GitHub (HA-aware)

1. O `openfwd` consulta `GET /repos/{owner}/{repo}/releases` (Stable) ou o último commit de `main`
   (Testing) e preenche `update_release`.
2. Download do tarball da tag para `/opt/openfw/releases/<versão>/`, com verificação de checksum e
   assinatura (minisign, chave pública embutida no instalador).
3. Migrations precisam ser backward-compatible (padrão expand/contract), para que o código antigo continue
   funcionando contra o schema novo durante a janela do rolling update.
4. O symlink `/opt/openfw/current` é trocado de forma atômica. Health check: serviços ativos,
   `iptables-restore --test` da revisão atual e `GET /healthz`. Se falhar, o symlink volta para a versão
   anterior.
5. Em HA, primeiro o Standby. Como ele é read-only, as migrations rodam no Master (são compatíveis com o
   código antigo) e o Standby só troca o código. Depois vem o failover controlado e, após confirmação,
   o antigo Master é atualizado.

## 9. Segurança e auditoria

* RBAC com 3 papéis: `admin` (tudo), `noc_operator` (leitura total, confirmar e reverter aplicações,
  failover; não edita usuários, AD, certificados nem updates) e `auditor` (somente leitura, auditoria
  e verificação da cadeia).
* Login local (argon2id) ou LDAPS, com o papel derivado de `directory_role_mapping`. TOTP obrigatório
  para `admin` por padrão. Bloqueio progressivo por tentativas.
* **Auditoria automática.** Triggers em todas as tabelas de configuração gravam `before`/`after`/`diff`
  (segredos mascarados) com o ator vindo de `SET LOCAL openfw.actor_*`. Nada escapa da auditoria, mesmo
  que um endpoint esqueça de registrar.
* **Imutabilidade.** `UPDATE`/`DELETE`/`TRUNCATE` em `audit_log` são bloqueados por trigger, e o role
  da aplicação só tem `INSERT`. Cada linha carrega `sha256(prev_hash || conteúdo)`, e
  `audit_log_verify()` detecta adulteração até por superusuário. Para âncora externa, o `openfwd`
  exporta periodicamente o último hash para o syslog/SIEM.
* **Headers no Apache:** HSTS, CSP estrita sem `unsafe-inline`, `X-Frame-Options DENY`,
  `X-Content-Type-Options nosniff`, `Referrer-Policy no-referrer`, `Permissions-Policy` restritiva e
  `Cross-Origin-Opener-Policy same-origin`. Só TLS 1.2+, cookies `Secure; HttpOnly; SameSite=Strict`
  e CSRF token em todo formulário.

## 10. Layout no appliance

```
/opt/openfw/releases/<versão>/     código (imutável por versão)
/opt/openfw/current -> releases/…  versão ativa
/etc/openfw/openfw.conf            bootstrap mínimo (modo, interfaces, node_id) - o resto está no banco
/etc/openfw/secrets/               master.key, ipc.key (0700 root)
/etc/openfw/tls/                   cert/chave do painel (renderizados do banco)
/var/lib/openfw/                   cache de compilação, bases GeoIP, snapshots locais de fallback
/run/openfw/openfwd.sock           socket de comando
/var/log/openfw/                   logs do instalador e do updater (o resto vai para o journald)
```
