-- =============================================================================
-- OpenFW - Migration 0001: schema inicial
-- -----------------------------------------------------------------------------
-- PostgreSQL >= 15 (Debian 13 "trixie" entrega o PostgreSQL 17).
--
-- Princípios:
--   * PostgreSQL é a fonte única da verdade. Nada é configurado "à mão" no SO:
--     o openfwd lê o estado confirmado (config_revision) e materializa no kernel.
--   * Tabelas de configuração = "working copy" editável pelo painel.
--     "Aplicar" congela a working copy em um snapshot JSONB imutável
--     (config_revision), que é o que o openfwd compila e aplica.
--   * Segredos (chaves privadas, PSKs, senhas de bind LDAP, segredos TOTP) são
--     cifrados na aplicação (AES-256-GCM, envelope com a master key em
--     /etc/openfw/secrets/master.key, legível apenas pelo openfwd) e gravados em
--     colunas *_enc (bytea). O banco nunca vê o texto claro.
--   * Toda alteração em tabelas de configuração gera auditoria automática por
--     trigger (diff JSON antes/depois), em cadeia de hash à prova de adulteração.
--   * Migrations futuras devem ser backward-compatible (expand/contract), pois o
--     rolling update em HA roda versões diferentes de código contra o mesmo banco.
--
-- O runner (installer/lib/migrate.sh) executa cada arquivo com
-- `psql --single-transaction`, como o role dono (SET ROLE openfw_owner), e
-- registra a versão em schema_migration na mesma transação. Por isso os arquivos
-- de migration NÃO têm BEGIN/COMMIT próprios.
-- =============================================================================

-- -----------------------------------------------------------------------------
-- Extensões e roles
-- -----------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS citext;     -- usernames/hostnames case-insensitive

DO $$
BEGIN
    -- Roles de grupo (NOLOGIN). O instalador cria os usuários de login
    -- (openfw_web, openfwd, openfw_metrics) e os coloca nestes grupos.
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_owner') THEN
        CREATE ROLE openfw_owner NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_app') THEN
        CREATE ROLE openfw_app NOLOGIN;      -- backend web (sem root)
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_daemon') THEN
        CREATE ROLE openfw_daemon NOLOGIN;   -- openfwd (privilegiado no SO, restrito no banco)
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_readonly') THEN
        CREATE ROLE openfw_readonly NOLOGIN; -- métricas / Zabbix / auditor
    END IF;
END
$$;

CREATE SCHEMA IF NOT EXISTS openfw AUTHORIZATION openfw_owner;
SET LOCAL search_path = openfw, public;

-- -----------------------------------------------------------------------------
-- Controle de migrations
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS schema_migration (
    version      text PRIMARY KEY,                 -- ex.: '0001'
    name         text NOT NULL,
    checksum     text NOT NULL,                    -- sha256 do arquivo .sql
    applied_at   timestamptz NOT NULL DEFAULT now(),
    app_version  text                              -- versão do OpenFW que aplicou
);

-- -----------------------------------------------------------------------------
-- Funções utilitárias
-- -----------------------------------------------------------------------------
CREATE FUNCTION set_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    NEW.updated_at := now();
    RETURN NEW;
END
$$;

-- Remove de um JSONB as chaves sensíveis antes de gravar na auditoria.
CREATE FUNCTION redact_secrets(doc jsonb) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
    SELECT COALESCE(
        jsonb_object_agg(
            key,
            CASE
                WHEN key LIKE '%\_enc' OR key IN ('password_hash', 'token_hash')
                    THEN to_jsonb('***redacted***'::text)
                WHEN key = 'content'   -- binários de branding
                    THEN to_jsonb('***binary***'::text)
                ELSE value
            END),
        '{}'::jsonb)
    FROM jsonb_each(doc)
$$;

-- -----------------------------------------------------------------------------
-- Sistema / nós
-- -----------------------------------------------------------------------------
CREATE TABLE system_setting (
    key         text PRIMARY KEY CHECK (key ~ '^[a-z0-9_.]+$'),
    value       jsonb NOT NULL,
    description text,
    updated_at  timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE system_setting IS
    'Configurações chave/valor: hostname/FQDN, timezone, NTP, DNS, canal de update, intervalo de sync AD, etc.';

-- Estado global da working copy (singleton).
CREATE TABLE config_state (
    id                  smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    working_version     bigint NOT NULL DEFAULT 0,   -- incrementa a cada alteração de config
    working_changed_at  timestamptz,
    has_pending_changes boolean NOT NULL DEFAULT false
);
INSERT INTO config_state (id) VALUES (1);

-- -----------------------------------------------------------------------------
-- Usuários, RBAC e tokens de API
-- -----------------------------------------------------------------------------
CREATE TABLE app_user (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username        citext NOT NULL UNIQUE,
    display_name    text,
    email           citext,
    source          text NOT NULL DEFAULT 'local' CHECK (source IN ('local', 'ldap')),
    external_dn     text,                       -- DN no AD quando source = 'ldap'
    external_guid   uuid,                       -- objectGUID do AD (estável a renomeações)
    password_hash   text,                       -- argon2id; NULL para usuários LDAP
    role            text NOT NULL CHECK (role IN ('admin', 'noc_operator', 'auditor')),
    totp_secret_enc bytea,
    totp_enabled    boolean NOT NULL DEFAULT false,
    session_epoch   integer NOT NULL DEFAULT 0, -- incrementar invalida todas as sessões (tokens stateless)
    is_active       boolean NOT NULL DEFAULT true,
    failed_logins   integer NOT NULL DEFAULT 0,
    locked_until    timestamptz,
    last_login_at   timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK (source <> 'local' OR password_hash IS NOT NULL),
    CHECK (NOT totp_enabled OR totp_secret_enc IS NOT NULL)
);
COMMENT ON COLUMN app_user.session_epoch IS
    'Sessões são tokens assinados (stateless) para funcionarem no nó Standby, que é read-only. '
    'O token carrega o epoch; se divergir, a sessão é inválida.';

CREATE TABLE api_token (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
    name         text NOT NULL,
    token_prefix text NOT NULL,                 -- primeiros caracteres, para identificação na UI
    token_hash   bytea NOT NULL UNIQUE,         -- sha256 do token; o token em si nunca é armazenado
    scopes       text[] NOT NULL DEFAULT ARRAY['metrics:read'],
    allowed_cidrs cidr[],                       -- NULL = qualquer origem
    expires_at   timestamptz,
    last_used_at timestamptz,
    revoked_at   timestamptz,
    created_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (scopes <@ ARRAY['metrics:read', 'status:read', 'config:read']::text[])
);

-- -----------------------------------------------------------------------------
-- Active Directory / LDAP
-- -----------------------------------------------------------------------------
CREATE TABLE directory_server (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name              text NOT NULL UNIQUE,
    host              text NOT NULL,
    port              integer NOT NULL DEFAULT 636 CHECK (port BETWEEN 1 AND 65535),
    security          text NOT NULL DEFAULT 'ldaps' CHECK (security IN ('ldaps', 'starttls')),
    priority          smallint NOT NULL DEFAULT 10,   -- menor = preferido (primário/secundário)
    base_dn           text NOT NULL,
    bind_dn           text NOT NULL,
    bind_password_enc bytea NOT NULL,
    ca_certificate_id bigint,                          -- FK adicionada após a tabela certificate
    user_filter       text NOT NULL DEFAULT '(&(objectClass=user)(sAMAccountName={username}))',
    group_base_dn     text,
    timeout_seconds   smallint NOT NULL DEFAULT 5 CHECK (timeout_seconds BETWEEN 1 AND 60),
    enabled           boolean NOT NULL DEFAULT true,
    last_test_at      timestamptz,
    last_test_ok      boolean,
    last_test_message text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now()
);

-- Cache de grupos para visualização/seleção na UI e para os mapeamentos.
CREATE TABLE directory_group (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    dn            text NOT NULL UNIQUE,
    cn            text NOT NULL,
    object_guid   uuid UNIQUE,
    description   text,
    last_seen_at  timestamptz NOT NULL DEFAULT now()
);

-- Grupo do AD -> papel no painel.
CREATE TABLE directory_role_mapping (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_id  bigint NOT NULL REFERENCES directory_group(id) ON DELETE CASCADE,
    role      text NOT NULL CHECK (role IN ('admin', 'noc_operator', 'auditor')),
    priority  smallint NOT NULL DEFAULT 100,  -- usuário em vários grupos: menor prioridade vence
    UNIQUE (group_id, role)
);

-- -----------------------------------------------------------------------------
-- Rede: interfaces físicas, VLANs, túneis, zonas e rotas
-- -----------------------------------------------------------------------------
CREATE TABLE network_interface (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            text NOT NULL UNIQUE CHECK (name ~ '^[a-zA-Z0-9._-]{1,15}$'),  -- IFNAMSIZ
    kind            text NOT NULL CHECK (kind IN ('physical', 'vlan', 'bond', 'wireguard', 'xfrm')),
    role            text NOT NULL DEFAULT 'none'
                    CHECK (role IN ('wan', 'lan', 'ha_sync', 'mgmt', 'dmz', 'opt', 'vpn', 'none')),
    parent_id       bigint REFERENCES network_interface(id) ON DELETE RESTRICT,
    vlan_tag        smallint CHECK (vlan_tag BETWEEN 1 AND 4094),
    mac_address     macaddr,                         -- usado para fixar nomes entre reboots
    description     text,
    mtu             integer CHECK (mtu BETWEEN 576 AND 9216),
    ipv4_mode       text NOT NULL DEFAULT 'static' CHECK (ipv4_mode IN ('static', 'dhcp', 'none')),
    ipv6_mode       text NOT NULL DEFAULT 'none'   CHECK (ipv6_mode IN ('static', 'slaac', 'dhcp6', 'none')),
    gateway4        inet CHECK (gateway4 IS NULL OR family(gateway4) = 4),
    gateway6        inet CHECK (gateway6 IS NULL OR family(gateway6) = 6),
    enabled         boolean NOT NULL DEFAULT true,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'vlan') = (vlan_tag IS NOT NULL AND parent_id IS NOT NULL)),
    UNIQUE (parent_id, vlan_tag)
);
-- Só pode haver uma interface HA/SYNC.
CREATE UNIQUE INDEX network_interface_one_ha_sync ON network_interface (role) WHERE role = 'ha_sync';

CREATE TABLE interface_address (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    interface_id  bigint NOT NULL REFERENCES network_interface(id) ON DELETE CASCADE,
    address       inet NOT NULL,          -- com prefixo, ex.: 192.0.2.1/24
    is_primary    boolean NOT NULL DEFAULT false,
    -- Em HA cada nó tem seu IP real; o endereço compartilhado é um VIP (ha_vip).
    node_id       smallint,               -- NULL = standalone; 1/2 = nó do cluster
    UNIQUE (interface_id, address, node_id)
);

CREATE TABLE zone (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name            text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z][A-Za-z0-9_-]{0,23}$'),
    description     text,
    default_policy  text NOT NULL DEFAULT 'drop' CHECK (default_policy IN ('accept', 'drop', 'reject')),
    is_system       boolean NOT NULL DEFAULT false,   -- WAN/LAN/HA criadas pelo instalador
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE zone_interface (
    zone_id       bigint NOT NULL REFERENCES zone(id) ON DELETE CASCADE,
    interface_id  bigint NOT NULL UNIQUE REFERENCES network_interface(id) ON DELETE CASCADE,  -- 1 zona por interface
    PRIMARY KEY (zone_id, interface_id)
);

CREATE TABLE static_route (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    destination   cidr NOT NULL,
    gateway       inet,
    interface_id  bigint REFERENCES network_interface(id) ON DELETE CASCADE,
    metric        integer NOT NULL DEFAULT 0,
    description   text,
    enabled       boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    CHECK (gateway IS NOT NULL OR interface_id IS NOT NULL)
);

-- -----------------------------------------------------------------------------
-- Objetos / aliases (materializados como ipset)
-- -----------------------------------------------------------------------------
CREATE TABLE alias (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z][A-Za-z0-9_]{0,25}$'),
    kind         text NOT NULL CHECK (kind IN ('host', 'network', 'port', 'geoip', 'url_table', 'dynamic')),
    ip_family    smallint NOT NULL DEFAULT 4 CHECK (ip_family IN (4, 6)),
    -- Nome do set no kernel (máx. 31 chars). Prefixo evita colisão com sets do sistema.
    ipset_name   text GENERATED ALWAYS AS ('ofw_' || lower(name) || CASE WHEN ip_family = 6 THEN '_6' ELSE '' END) STORED,
    url          text,                             -- kind = url_table (lista externa)
    refresh_interval interval,                     -- kind = url_table
    description  text,
    is_system    boolean NOT NULL DEFAULT false,   -- ex.: aliases dinâmicos de grupos de VPN
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CHECK ((kind = 'url_table') = (url IS NOT NULL))
);
COMMENT ON COLUMN alias.kind IS
    'host: hash:ip | network: hash:net | port: bitmap:port | geoip: hash:net gerado da base GeoIP local | '
    'url_table: hash:net baixado periodicamente | dynamic: preenchido pelo openfwd (ex.: IPs de usuários de um grupo VPN, scanners detectados)';

CREATE TABLE alias_entry (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    alias_id        bigint NOT NULL REFERENCES alias(id) ON DELETE CASCADE,
    address         inet,                              -- host ou rede
    port_from       integer CHECK (port_from BETWEEN 0 AND 65535),
    port_to         integer CHECK (port_to BETWEEN 0 AND 65535),
    country_code    char(2) CHECK (country_code ~ '^[A-Z]{2}$'),
    nested_alias_id bigint REFERENCES alias(id) ON DELETE RESTRICT,
    comment         text,
    CHECK (num_nonnulls(address, port_from, country_code, nested_alias_id) = 1),
    CHECK (port_to IS NULL OR (port_from IS NOT NULL AND port_to >= port_from)),
    CHECK (nested_alias_id IS DISTINCT FROM alias_id)
);
CREATE INDEX alias_entry_alias_idx ON alias_entry (alias_id);

-- -----------------------------------------------------------------------------
-- Políticas de proteção: rate limit, GeoIP, detecção de port scan
-- -----------------------------------------------------------------------------
CREATE TABLE rate_limit_policy (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         text NOT NULL UNIQUE,
    rate         integer NOT NULL CHECK (rate > 0),
    per          text NOT NULL DEFAULT 'second' CHECK (per IN ('second', 'minute', 'hour')),
    burst        integer NOT NULL DEFAULT 5 CHECK (burst > 0),
    mode         text NOT NULL DEFAULT 'srcip' CHECK (mode IN ('srcip', 'dstip', 'srcip,dstport', 'global')),
    action       text NOT NULL DEFAULT 'drop' CHECK (action IN ('drop', 'reject', 'log')),
    description  text,
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE rate_limit_policy IS 'Compilada para -m hashlimit (por origem/destino) ou -m limit (global).';

CREATE TABLE geoip_policy (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name           text NOT NULL UNIQUE,
    direction      text NOT NULL CHECK (direction IN ('inbound', 'outbound', 'both')),
    country_codes  char(2)[] NOT NULL CHECK (cardinality(country_codes) > 0),
    mode           text NOT NULL DEFAULT 'block' CHECK (mode IN ('block', 'allow_only')),
    interface_id   bigint REFERENCES network_interface(id) ON DELETE CASCADE,  -- NULL = todas as WAN
    log            boolean NOT NULL DEFAULT true,
    enabled        boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Proteções globais (singleton): port scan, SYN flood, pacotes inválidos.
CREATE TABLE threat_protection (
    id                       smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    drop_invalid             boolean NOT NULL DEFAULT true,
    syn_flood_enabled        boolean NOT NULL DEFAULT true,
    syn_flood_rate_per_sec   integer NOT NULL DEFAULT 50,
    syn_flood_burst          integer NOT NULL DEFAULT 100,
    portscan_enabled         boolean NOT NULL DEFAULT true,
    portscan_ports_threshold integer NOT NULL DEFAULT 15,   -- portas distintas ...
    portscan_window_seconds  integer NOT NULL DEFAULT 60,   -- ... dentro desta janela
    portscan_block_seconds   integer NOT NULL DEFAULT 3600, -- timeout do ipset de bloqueio
    portscan_whitelist_alias_id bigint REFERENCES alias(id) ON DELETE SET NULL,
    updated_at               timestamptz NOT NULL DEFAULT now()
);
INSERT INTO threat_protection (id) VALUES (1);

-- -----------------------------------------------------------------------------
-- Regras de firewall (filter) e NAT
-- -----------------------------------------------------------------------------
CREATE TABLE fw_rule (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain              text NOT NULL CHECK (chain IN ('INPUT', 'FORWARD', 'OUTPUT')),
    position           integer NOT NULL CHECK (position >= 0),
    enabled            boolean NOT NULL DEFAULT true,
    action             text NOT NULL CHECK (action IN ('accept', 'drop', 'reject', 'log')),
    ip_family          smallint NOT NULL DEFAULT 4 CHECK (ip_family IN (4, 6, 46)),  -- 46 = ambos
    in_interface_id    bigint REFERENCES network_interface(id) ON DELETE RESTRICT,
    out_interface_id   bigint REFERENCES network_interface(id) ON DELETE RESTRICT,
    in_zone_id         bigint REFERENCES zone(id) ON DELETE RESTRICT,
    out_zone_id        bigint REFERENCES zone(id) ON DELETE RESTRICT,
    protocol           text NOT NULL DEFAULT 'any'
                       CHECK (protocol IN ('any', 'tcp', 'udp', 'tcp_udp', 'icmp', 'icmpv6', 'esp', 'ah', 'gre')),
    icmp_type          text,
    src_address        inet,
    src_alias_id       bigint REFERENCES alias(id) ON DELETE RESTRICT,
    src_negate         boolean NOT NULL DEFAULT false,
    dst_address        inet,
    dst_alias_id       bigint REFERENCES alias(id) ON DELETE RESTRICT,
    dst_negate         boolean NOT NULL DEFAULT false,
    src_port_from      integer CHECK (src_port_from BETWEEN 0 AND 65535),
    src_port_to        integer CHECK (src_port_to BETWEEN 0 AND 65535),
    dst_port_from      integer CHECK (dst_port_from BETWEEN 0 AND 65535),
    dst_port_to        integer CHECK (dst_port_to BETWEEN 0 AND 65535),
    dst_port_alias_id  bigint REFERENCES alias(id) ON DELETE RESTRICT,
    ct_states          text[] CHECK (ct_states <@ ARRAY['NEW', 'ESTABLISHED', 'RELATED', 'INVALID', 'UNTRACKED']::text[]),
    rate_limit_id      bigint REFERENCES rate_limit_policy(id) ON DELETE RESTRICT,
    log                boolean NOT NULL DEFAULT false,
    log_prefix         text CHECK (length(log_prefix) <= 29),
    comment            text CHECK (length(comment) <= 256),
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CHECK (num_nonnulls(src_address, src_alias_id) <= 1),
    CHECK (num_nonnulls(dst_address, dst_alias_id) <= 1),
    CHECK (num_nonnulls(dst_port_from, dst_port_alias_id) <= 1),
    CHECK (num_nonnulls(in_interface_id, in_zone_id) <= 1),
    CHECK (num_nonnulls(out_interface_id, out_zone_id) <= 1),
    CHECK (chain <> 'INPUT'  OR (out_interface_id IS NULL AND out_zone_id IS NULL)),
    CHECK (chain <> 'OUTPUT' OR (in_interface_id IS NULL AND in_zone_id IS NULL)),
    CHECK (src_port_to IS NULL OR src_port_to >= src_port_from),
    CHECK (dst_port_to IS NULL OR dst_port_to >= dst_port_from),
    CHECK ((src_port_from IS NULL AND dst_port_from IS NULL AND dst_port_alias_id IS NULL)
           OR protocol IN ('tcp', 'udp', 'tcp_udp')),
    -- DEFERRABLE permite reordenar regras (swap de posições) dentro de uma transação.
    CONSTRAINT fw_rule_position_uq UNIQUE (chain, position) DEFERRABLE INITIALLY DEFERRED
);

CREATE TABLE nat_rule (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    type               text NOT NULL CHECK (type IN ('snat', 'dnat', 'masquerade', 'port_forward', 'no_nat')),
    position           integer NOT NULL CHECK (position >= 0),
    enabled            boolean NOT NULL DEFAULT true,
    ip_family          smallint NOT NULL DEFAULT 4 CHECK (ip_family IN (4, 6)),
    in_interface_id    bigint REFERENCES network_interface(id) ON DELETE RESTRICT,   -- DNAT/port_forward
    out_interface_id   bigint REFERENCES network_interface(id) ON DELETE RESTRICT,   -- SNAT/masquerade
    protocol           text NOT NULL DEFAULT 'any' CHECK (protocol IN ('any', 'tcp', 'udp', 'tcp_udp')),
    src_address        inet,
    src_alias_id       bigint REFERENCES alias(id) ON DELETE RESTRICT,
    dst_address        inet,
    dst_alias_id       bigint REFERENCES alias(id) ON DELETE RESTRICT,
    dst_port_from      integer CHECK (dst_port_from BETWEEN 1 AND 65535),
    dst_port_to        integer CHECK (dst_port_to BETWEEN 1 AND 65535),
    to_address         inet,          -- SNAT: IP de saída | DNAT: IP interno
    to_port_from       integer CHECK (to_port_from BETWEEN 1 AND 65535),
    to_port_to         integer CHECK (to_port_to BETWEEN 1 AND 65535),
    -- port_forward cria automaticamente a regra ACCEPT correspondente em FORWARD.
    create_filter_rule boolean NOT NULL DEFAULT true,
    nat_reflection     boolean NOT NULL DEFAULT false,  -- hairpin NAT para clientes da LAN
    log                boolean NOT NULL DEFAULT false,
    comment            text CHECK (length(comment) <= 256),
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    CHECK (type NOT IN ('snat', 'dnat', 'port_forward') OR to_address IS NOT NULL),
    CHECK (type NOT IN ('snat', 'masquerade') OR out_interface_id IS NOT NULL),
    CHECK (type NOT IN ('dnat', 'port_forward') OR in_interface_id IS NOT NULL),
    CHECK (type <> 'port_forward' OR (protocol <> 'any' AND dst_port_from IS NOT NULL)),
    CHECK (num_nonnulls(src_address, src_alias_id) <= 1),
    CHECK (num_nonnulls(dst_address, dst_alias_id) <= 1),
    CHECK (dst_port_to IS NULL OR dst_port_to >= dst_port_from),
    CHECK (to_port_to IS NULL OR to_port_to >= to_port_from),
    CONSTRAINT nat_rule_position_uq UNIQUE (position) DEFERRABLE INITIALLY DEFERRED
);

-- -----------------------------------------------------------------------------
-- Versionamento: revisões imutáveis + jobs de aplicação (Dead Man's Switch)
-- -----------------------------------------------------------------------------
CREATE TABLE config_revision (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    parent_id          bigint REFERENCES config_revision(id),
    created_at         timestamptz NOT NULL DEFAULT now(),
    created_by         bigint REFERENCES app_user(id) ON DELETE SET NULL,
    message            text,
    -- Snapshot completo e auto-contido da working copy (o que o openfwd compila).
    snapshot           jsonb NOT NULL,
    snapshot_sha256    bytea NOT NULL,
    -- Diff estrutural em relação ao parent, exibido na tela de histórico.
    diff_from_parent   jsonb,
    -- Artefatos compilados (preenchidos pelo openfwd; idênticos em ambos os nós se o hash bater).
    compiled_ipset     text,
    compiled_ip4tables text,
    compiled_ip6tables text,
    compiled_sha256    bytea,
    compiler_version   text,
    status             text NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'compiled', 'applied', 'confirmed', 'rolled_back', 'failed', 'superseded')),
    is_last_known_good boolean NOT NULL DEFAULT false,
    status_changed_at  timestamptz NOT NULL DEFAULT now()
);
-- Exatamente uma revisão "último snapshot válido" (alvo do auto-rollback).
CREATE UNIQUE INDEX config_revision_one_lkg ON config_revision (is_last_known_good) WHERE is_last_known_good;
CREATE INDEX config_revision_created_idx ON config_revision (created_at DESC);

-- Snapshots são imutáveis: apenas status/compilação podem mudar.
CREATE FUNCTION config_revision_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.snapshot IS DISTINCT FROM OLD.snapshot
       OR NEW.snapshot_sha256 IS DISTINCT FROM OLD.snapshot_sha256
       OR NEW.parent_id IS DISTINCT FROM OLD.parent_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at
       OR NEW.created_by IS DISTINCT FROM OLD.created_by THEN
        RAISE EXCEPTION 'config_revision % é imutável (somente status/artefatos podem mudar)', OLD.id;
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        NEW.status_changed_at := now();
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER config_revision_guard BEFORE UPDATE ON config_revision
    FOR EACH ROW EXECUTE FUNCTION config_revision_guard();

CREATE TABLE apply_job (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    revision_id      bigint NOT NULL REFERENCES config_revision(id),
    kind             text NOT NULL DEFAULT 'apply' CHECK (kind IN ('apply', 'rollback', 'reapply')),
    requested_by     bigint REFERENCES app_user(id) ON DELETE SET NULL,
    requested_at     timestamptz NOT NULL DEFAULT now(),
    requested_from   inet,
    -- Dead Man's Switch: 0 desativa (somente para mudanças não críticas).
    deadman_seconds  integer NOT NULL DEFAULT 60 CHECK (deadman_seconds = 0 OR deadman_seconds BETWEEN 15 AND 900),
    deadline_at      timestamptz,          -- preenchido pelo openfwd ao aplicar
    state            text NOT NULL DEFAULT 'queued'
                     CHECK (state IN ('queued', 'testing', 'applying', 'awaiting_confirmation',
                                      'confirmed', 'reverted', 'failed', 'cancelled')),
    confirmed_by     bigint REFERENCES app_user(id) ON DELETE SET NULL,
    confirmed_at     timestamptz,
    reverted_to_revision_id bigint REFERENCES config_revision(id),
    error            text,
    log              text,
    started_at       timestamptz,
    finished_at      timestamptz
);
-- No máximo um job em andamento por vez.
CREATE UNIQUE INDEX apply_job_single_active ON apply_job ((true))
    WHERE state IN ('queued', 'testing', 'applying', 'awaiting_confirmation');

-- Acorda o openfwd (no Master) quando um job é criado/confirmado.
-- Observação: NOTIFY não chega a réplicas hot standby; no Standby o openfwd faz
-- polling de config_revision / pg_last_wal_replay_lsn().
CREATE FUNCTION apply_job_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_notify('openfwd_jobs', json_build_object('job_id', NEW.id, 'state', NEW.state)::text);
    RETURN NEW;
END
$$;
CREATE TRIGGER apply_job_notify AFTER INSERT OR UPDATE OF state, confirmed_at ON apply_job
    FOR EACH ROW EXECUTE FUNCTION apply_job_notify();

-- -----------------------------------------------------------------------------
-- Alta disponibilidade
-- -----------------------------------------------------------------------------
CREATE TABLE ha_cluster (
    id                   smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled              boolean NOT NULL DEFAULT false,
    cluster_name         text NOT NULL DEFAULT 'openfw',
    vrrp_router_id       smallint NOT NULL DEFAULT 51 CHECK (vrrp_router_id BETWEEN 1 AND 255),
    advert_interval_ms   integer NOT NULL DEFAULT 1000 CHECK (advert_interval_ms BETWEEN 100 AND 10000),
    preempt              boolean NOT NULL DEFAULT false,  -- false evita flapping após recuperação
    sync_interface_id    bigint REFERENCES network_interface(id) ON DELETE RESTRICT,
    sync_network         cidr,                             -- ex.: 10.255.255.0/30
    conntrackd_mode      text NOT NULL DEFAULT 'ftfw' CHECK (conntrackd_mode IN ('ftfw', 'notrack')),
    maintenance_mode     boolean NOT NULL DEFAULT false,   -- suspende failover automático
    replication_slot     text NOT NULL DEFAULT 'openfw_standby',
    updated_at           timestamptz NOT NULL DEFAULT now()
);
INSERT INTO ha_cluster (id) VALUES (1);

CREATE TABLE ha_node (
    id                 smallint PRIMARY KEY CHECK (id IN (1, 2)),
    hostname           citext NOT NULL UNIQUE,
    sync_address       inet NOT NULL,          -- IP na interface HA/SYNC
    mgmt_url           text,                    -- link exibido no banner "Modo Standby"
    vrrp_priority      smallint NOT NULL CHECK (vrrp_priority BETWEEN 1 AND 254),
    preferred_role     text NOT NULL CHECK (preferred_role IN ('master', 'backup')),
    -- Chave pública/fingerprint do certificado mTLS do canal peer-to-peer do openfwd.
    peer_cert_fingerprint bytea,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE ha_vip (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    interface_id  bigint NOT NULL REFERENCES network_interface(id) ON DELETE CASCADE,
    address       inet NOT NULL UNIQUE,
    description   text,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- Histórico de eventos do cluster (gravado pelo Master; o Standby é read-only).
CREATE TABLE ha_event (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    node_id     smallint REFERENCES ha_node(id),
    event       text NOT NULL CHECK (event IN ('became_master', 'became_backup', 'fault', 'manual_failover',
                                               'maintenance_on', 'maintenance_off', 'sync_hash_mismatch',
                                               'replication_lag', 'peer_unreachable')),
    details     jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX ha_event_time_idx ON ha_event (occurred_at DESC);

-- -----------------------------------------------------------------------------
-- PKI: CAs, certificados, ACME
-- -----------------------------------------------------------------------------
CREATE TABLE certificate_authority (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name             text NOT NULL UNIQUE,
    is_internal      boolean NOT NULL,          -- true = CA do OpenFW (tem chave); false = CA externa confiável
    subject          text NOT NULL,
    certificate_pem  text NOT NULL,
    private_key_enc  bytea,
    next_serial      bigint NOT NULL DEFAULT 1,
    crl_pem          text,
    crl_updated_at   timestamptz,
    not_before       timestamptz NOT NULL,
    not_after        timestamptz NOT NULL,
    created_at       timestamptz NOT NULL DEFAULT now(),
    CHECK (is_internal = (private_key_enc IS NOT NULL))
);

CREATE TABLE acme_account (
    id               bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    directory_url    text NOT NULL DEFAULT 'https://acme-v02.api.letsencrypt.org/directory',
    email            citext NOT NULL,
    account_key_enc  bytea,
    account_uri      text,
    created_at       timestamptz NOT NULL DEFAULT now(),
    UNIQUE (directory_url, email)
);

CREATE TABLE certificate (
    id                  bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name                text NOT NULL UNIQUE,
    purpose             text NOT NULL CHECK (purpose IN ('web_ui', 'vpn_server', 'vpn_client', 'ha_peer', 'other')),
    source              text NOT NULL CHECK (source IN ('acme', 'upload', 'internal_ca', 'self_signed')),
    subject             text NOT NULL,
    subject_alt_names   text[] NOT NULL DEFAULT '{}',
    issuer              text NOT NULL,
    serial_hex          text NOT NULL,
    fingerprint_sha256  bytea NOT NULL UNIQUE,
    not_before          timestamptz NOT NULL,
    not_after           timestamptz NOT NULL,
    certificate_pem     text NOT NULL,
    chain_pem           text,
    private_key_enc     bytea,
    issued_by_ca_id     bigint REFERENCES certificate_authority(id) ON DELETE RESTRICT,
    -- ACME
    acme_account_id     bigint REFERENCES acme_account(id) ON DELETE SET NULL,
    acme_challenge      text CHECK (acme_challenge IN ('http-01', 'dns-01')),
    acme_dns_provider   text CHECK (acme_dns_provider IN ('cloudflare', 'route53', 'rfc2136', 'manual')),
    acme_dns_credentials_enc bytea,
    auto_renew          boolean NOT NULL DEFAULT false,
    renew_before_days   smallint NOT NULL DEFAULT 30,
    last_renew_attempt_at timestamptz,
    last_renew_error    text,
    -- Revogação (certificados emitidos pela CA interna)
    revoked_at          timestamptz,
    revocation_reason   text,
    expiry_alert_days   smallint NOT NULL DEFAULT 21,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now(),
    CHECK ((source = 'acme') = (acme_account_id IS NOT NULL AND acme_challenge IS NOT NULL)),
    CHECK (acme_challenge IS DISTINCT FROM 'dns-01' OR acme_dns_provider IS NOT NULL),
    CHECK ((source = 'internal_ca') = (issued_by_ca_id IS NOT NULL)),
    CHECK (not_after > not_before)
);
CREATE INDEX certificate_expiry_idx ON certificate (not_after) WHERE revoked_at IS NULL;
-- Um único certificado ativo para o painel web.
CREATE UNIQUE INDEX certificate_one_web_ui ON certificate (purpose) WHERE purpose = 'web_ui' AND revoked_at IS NULL;

ALTER TABLE directory_server
    ADD CONSTRAINT directory_server_ca_fk FOREIGN KEY (ca_certificate_id)
    REFERENCES certificate_authority(id) ON DELETE RESTRICT;

-- -----------------------------------------------------------------------------
-- VPN: pools, políticas por grupo do AD, IPsec (strongSwan) e WireGuard
-- -----------------------------------------------------------------------------
CREATE TABLE ip_pool (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         text NOT NULL UNIQUE,
    network      cidr NOT NULL,
    range_start  inet NOT NULL,
    range_end    inet NOT NULL,
    dns_servers  inet[] NOT NULL DEFAULT '{}',
    used_by      text NOT NULL CHECK (used_by IN ('ipsec', 'wireguard')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    CHECK (range_start << network AND range_end << network AND range_end >= range_start)
);
-- Pools não podem se sobrepor.
ALTER TABLE ip_pool ADD CONSTRAINT ip_pool_no_overlap EXCLUDE USING gist (network inet_ops WITH &&);

-- Grupo do AD -> pool de IPs + alias dinâmico usado nas regras de firewall.
-- Ex.: "VPN-Financeiro" recebe 10.20.1.0/24 e o alias VPN_FINANCEIRO, que as
-- regras de FORWARD referenciam para liberar só o ERP.
CREATE TABLE vpn_group_policy (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_id        bigint NOT NULL REFERENCES directory_group(id) ON DELETE CASCADE,
    vpn_type        text NOT NULL CHECK (vpn_type IN ('ipsec', 'wireguard')),
    pool_id         bigint NOT NULL REFERENCES ip_pool(id) ON DELETE RESTRICT,
    member_alias_id bigint REFERENCES alias(id) ON DELETE SET NULL,  -- alias kind='dynamic'
    priority        smallint NOT NULL DEFAULT 100,  -- usuário em vários grupos: menor vence
    split_tunnel_networks cidr[],                   -- NULL = full tunnel
    description     text,
    created_at      timestamptz NOT NULL DEFAULT now(),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (group_id, vpn_type)
);

CREATE TABLE ipsec_connection (
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name              text NOT NULL UNIQUE CHECK (name ~ '^[A-Za-z0-9_-]{1,32}$'),
    type              text NOT NULL CHECK (type IN ('site_to_site', 'road_warrior')),
    enabled           boolean NOT NULL DEFAULT true,
    local_addrs       text[] NOT NULL DEFAULT '{%any}',
    remote_addrs      text[] NOT NULL DEFAULT '{%any}',
    local_id          text,
    remote_id         text,
    local_auth        text NOT NULL CHECK (local_auth IN ('psk', 'pubkey')),
    remote_auth       text NOT NULL CHECK (remote_auth IN ('psk', 'pubkey', 'eap-mschapv2', 'eap-tls', 'eap-radius')),
    psk_enc           bytea,
    certificate_id    bigint REFERENCES certificate(id) ON DELETE RESTRICT,
    remote_ca_id      bigint REFERENCES certificate_authority(id) ON DELETE RESTRICT,
    ike_proposals     text[] NOT NULL DEFAULT '{aes256gcm16-prfsha384-ecp384,aes256-sha256-modp2048}',
    dpd_delay_seconds integer NOT NULL DEFAULT 30,
    rekey_seconds     integer NOT NULL DEFAULT 14400,
    mobike            boolean NOT NULL DEFAULT true,
    default_pool_id   bigint REFERENCES ip_pool(id) ON DELETE RESTRICT,  -- road warrior sem grupo mapeado
    xfrm_interface_id bigint REFERENCES network_interface(id) ON DELETE SET NULL,  -- route-based (if_id)
    created_at        timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    CHECK ((local_auth = 'psk' OR remote_auth = 'psk') = (psk_enc IS NOT NULL)),
    CHECK (local_auth <> 'pubkey' OR certificate_id IS NOT NULL),
    CHECK (type = 'road_warrior' OR remote_auth IN ('psk', 'pubkey'))
);

CREATE TABLE ipsec_child (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    connection_id  bigint NOT NULL REFERENCES ipsec_connection(id) ON DELETE CASCADE,
    name           text NOT NULL CHECK (name ~ '^[A-Za-z0-9_-]{1,32}$'),
    mode           text NOT NULL DEFAULT 'tunnel' CHECK (mode IN ('tunnel', 'transport')),
    local_ts       cidr[] NOT NULL,
    remote_ts      cidr[],               -- NULL em road warrior (dinâmico)
    esp_proposals  text[] NOT NULL DEFAULT '{aes256gcm16-ecp384,aes256-sha256-modp2048}',
    start_action   text NOT NULL DEFAULT 'trap' CHECK (start_action IN ('none', 'trap', 'start')),
    close_action   text NOT NULL DEFAULT 'none' CHECK (close_action IN ('none', 'trap', 'start')),
    UNIQUE (connection_id, name)
);

CREATE TABLE wg_interface (
    id                   bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    network_interface_id bigint NOT NULL UNIQUE REFERENCES network_interface(id) ON DELETE CASCADE, -- kind = 'wireguard'
    type                 text NOT NULL CHECK (type IN ('site_to_site', 'road_warrior')),
    listen_port          integer NOT NULL UNIQUE CHECK (listen_port BETWEEN 1 AND 65535),
    private_key_enc      bytea NOT NULL,
    public_key           text NOT NULL UNIQUE CHECK (public_key ~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$'),
    tunnel_address       inet NOT NULL,           -- IP do firewall dentro do túnel
    pool_id              bigint REFERENCES ip_pool(id) ON DELETE RESTRICT,
    public_endpoint      text,                    -- host:porta divulgado nos perfis (ex.: FQDN da WAN/VIP)
    client_dns           inet[] NOT NULL DEFAULT '{}',
    client_allowed_ips   cidr[] NOT NULL DEFAULT '{0.0.0.0/0}',   -- full tunnel por padrão
    self_service_enabled boolean NOT NULL DEFAULT false,          -- portal de autoatendimento (AD)
    self_service_group_id bigint REFERENCES directory_group(id) ON DELETE SET NULL, -- quem pode usar o portal
    max_peers_per_user   smallint NOT NULL DEFAULT 3,
    enabled              boolean NOT NULL DEFAULT true,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE wg_peer (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    wg_interface_id    bigint NOT NULL REFERENCES wg_interface(id) ON DELETE CASCADE,
    name               text NOT NULL,
    kind               text NOT NULL CHECK (kind IN ('site', 'user')),
    -- Vínculo com o AD (kind = 'user'): objectGUID sobrevive a renomeações.
    owner_username     citext,
    owner_guid         uuid,
    group_policy_id    bigint REFERENCES vpn_group_policy(id) ON DELETE SET NULL,
    public_key         text NOT NULL UNIQUE CHECK (public_key ~ '^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$'),
    -- Somente quando o servidor gerou o par de chaves (para re-download no portal).
    private_key_enc    bytea,
    preshared_key_enc  bytea,
    tunnel_address     inet NOT NULL,
    allowed_ips        cidr[] NOT NULL,            -- lado do servidor
    endpoint           text,                       -- site_to_site
    persistent_keepalive smallint CHECK (persistent_keepalive BETWEEN 0 AND 3600),
    enabled            boolean NOT NULL DEFAULT true,
    disabled_reason    text CHECK (disabled_reason IN ('manual', 'ad_account_disabled', 'ad_account_removed',
                                                       'ad_group_removed', 'expired')),
    created_via        text NOT NULL DEFAULT 'admin' CHECK (created_via IN ('admin', 'portal')),
    expires_at         timestamptz,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (wg_interface_id, tunnel_address),
    CHECK (kind <> 'user' OR owner_username IS NOT NULL),
    CHECK (enabled OR disabled_reason IS NOT NULL)
);
CREATE INDEX wg_peer_owner_idx ON wg_peer (owner_guid) WHERE owner_guid IS NOT NULL;

-- Execuções da rotina de sincronização WireGuard x AD.
CREATE TABLE wg_ad_sync_run (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    status          text NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'ok', 'partial', 'failed')),
    directory_server_id bigint REFERENCES directory_server(id) ON DELETE SET NULL,
    peers_checked   integer NOT NULL DEFAULT 0,
    peers_disabled  integer NOT NULL DEFAULT 0,
    peers_reenabled integer NOT NULL DEFAULT 0,
    errors          jsonb NOT NULL DEFAULT '[]'
);

-- -----------------------------------------------------------------------------
-- Branding / white-label
-- -----------------------------------------------------------------------------
CREATE TABLE branding_asset (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind        text NOT NULL CHECK (kind IN ('login_background', 'login_logo', 'menu_logo', 'favicon')),
    mime_type   text NOT NULL CHECK (mime_type IN ('image/png', 'image/jpeg', 'image/webp',
                                                    'image/svg+xml', 'image/x-icon', 'image/vnd.microsoft.icon')),
    content     bytea NOT NULL CHECK (octet_length(content) <= 2 * 1024 * 1024),
    sha256      bytea NOT NULL,       -- usado como ETag / cache-busting
    width       integer,
    height      integer,
    uploaded_by bigint REFERENCES app_user(id) ON DELETE SET NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);
COMMENT ON TABLE branding_asset IS 'SVG é sanitizado no upload e servido com CSP restritiva e Content-Disposition.';

CREATE TABLE branding (
    id                        smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    product_name              text NOT NULL DEFAULT 'OpenFW' CHECK (length(product_name) BETWEEN 1 AND 64),
    theme                     text NOT NULL DEFAULT 'dark' CHECK (theme IN ('dark', 'light')),
    accent_color              text NOT NULL DEFAULT '#00b4d8' CHECK (accent_color ~ '^#[0-9a-fA-F]{6}$'),
    login_background_color    text NOT NULL DEFAULT '#0b1320' CHECK (login_background_color ~ '^#[0-9a-fA-F]{6}$'),
    login_background_asset_id bigint REFERENCES branding_asset(id) ON DELETE SET NULL,
    login_logo_asset_id       bigint REFERENCES branding_asset(id) ON DELETE SET NULL,
    menu_logo_asset_id        bigint REFERENCES branding_asset(id) ON DELETE SET NULL,
    favicon_asset_id          bigint REFERENCES branding_asset(id) ON DELETE SET NULL,
    login_banner              text CHECK (length(login_banner) <= 4000),  -- aviso legal / MOTD (texto puro)
    login_banner_require_ack  boolean NOT NULL DEFAULT false,
    updated_at                timestamptz NOT NULL DEFAULT now()
);
INSERT INTO branding (id) VALUES (1);

-- -----------------------------------------------------------------------------
-- Atualizações via GitHub (HA-aware)
-- -----------------------------------------------------------------------------
CREATE TABLE update_release (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    channel        text NOT NULL CHECK (channel IN ('stable', 'testing')),
    tag            text NOT NULL,          -- tag da release ou SHA do commit (testing)
    commit_sha     text NOT NULL CHECK (commit_sha ~ '^[0-9a-f]{40}$'),
    published_at   timestamptz,
    title          text,
    notes_md       text,
    tarball_url    text,
    tarball_sha256 text,
    signature      text,                   -- assinatura (minisign/GPG) verificada antes de instalar
    min_schema     text,                   -- versão mínima de schema compatível
    fetched_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (channel, tag)
);

CREATE TABLE update_job (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    rolling_id      uuid NOT NULL DEFAULT gen_random_uuid(),  -- agrupa as etapas Standby -> failover -> Master
    node_id         smallint,                                  -- NULL = standalone
    release_id      bigint REFERENCES update_release(id),
    from_version    text NOT NULL,
    from_commit     text NOT NULL,
    to_version      text NOT NULL,
    to_commit       text NOT NULL,
    phase           text NOT NULL DEFAULT 'pending'
                    CHECK (phase IN ('pending', 'downloading', 'verifying', 'migrating', 'validating',
                                     'health_check', 'awaiting_failover', 'awaiting_confirmation',
                                     'done', 'rolling_back', 'rolled_back', 'failed')),
    started_by      bigint REFERENCES app_user(id) ON DELETE SET NULL,
    started_at      timestamptz NOT NULL DEFAULT now(),
    finished_at     timestamptz,
    log             text NOT NULL DEFAULT '',
    error           text
);
COMMENT ON TABLE update_job IS
    'Gravado pelo Master. As etapas executadas no Standby (read-only) são reportadas ao Master pelo canal peer do openfwd.';

-- -----------------------------------------------------------------------------
-- Telemetria persistida (agregada). Eventos brutos trafegam em memória
-- (ulogd2 -> openfwd -> SSE/WebSocket) e só agregados por minuto são gravados,
-- para não inflar o WAL replicado para o Standby.
-- -----------------------------------------------------------------------------
CREATE TABLE fw_block_stat (
    bucket        timestamptz NOT NULL,            -- truncado ao minuto
    src_ip        inet NOT NULL,
    src_country   char(2),
    dst_ip        inet NOT NULL,
    dst_port      integer NOT NULL DEFAULT 0,
    protocol      smallint NOT NULL,               -- número IANA
    in_interface  text NOT NULL,
    reason        text NOT NULL DEFAULT 'rule',    -- rule | geoip | portscan | ratelimit | invalid
    packets       bigint NOT NULL DEFAULT 0,
    bytes         bigint NOT NULL DEFAULT 0,
    PRIMARY KEY (bucket, src_ip, dst_ip, dst_port, protocol, in_interface, reason)
) PARTITION BY RANGE (bucket);
CREATE TABLE fw_block_stat_default PARTITION OF fw_block_stat DEFAULT;

-- O openfwd chama diariamente para criar as próximas partições e descartar as antigas.
CREATE FUNCTION fw_block_stat_maintain(days_ahead integer DEFAULT 7, retention_days integer DEFAULT 30)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    d date;
    part record;
BEGIN
    FOR d IN SELECT generate_series(current_date, current_date + days_ahead, interval '1 day')::date LOOP
        EXECUTE format(
            'CREATE TABLE IF NOT EXISTS openfw.%I PARTITION OF openfw.fw_block_stat FOR VALUES FROM (%L) TO (%L)',
            'fw_block_stat_' || to_char(d, 'YYYYMMDD'), d, d + 1);
    END LOOP;
    FOR part IN
        SELECT c.relname FROM pg_inherits i
        JOIN pg_class c ON c.oid = i.inhrelid
        WHERE i.inhparent = 'openfw.fw_block_stat'::regclass
          AND c.relname ~ '^fw_block_stat_\d{8}$'
          AND to_date(right(c.relname, 8), 'YYYYMMDD') < current_date - retention_days
    LOOP
        EXECUTE format('DROP TABLE openfw.%I', part.relname);
    END LOOP;
END
$$;

-- -----------------------------------------------------------------------------
-- Auditoria imutável (append-only + cadeia de hash SHA-256)
-- -----------------------------------------------------------------------------
CREATE TABLE audit_log (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain_seq      bigint NOT NULL UNIQUE,       -- ordem da cadeia (atribuída sob lock)
    occurred_at    timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor_user_id  bigint,                       -- sem FK: o log sobrevive à exclusão do usuário
    actor_username text,
    actor_ip       inet,
    user_agent     text,
    action         text NOT NULL,                -- insert | update | delete | login | login_failed | apply | confirm | failover ...
    resource_type  text NOT NULL,                -- nome da tabela ou recurso lógico
    resource_id    text,
    before         jsonb,
    after          jsonb,
    diff           jsonb,                        -- {campo: {old, new}}
    revision_id    bigint,
    prev_hash      bytea NOT NULL,
    row_hash       bytea NOT NULL
);
CREATE INDEX audit_log_time_idx ON audit_log (occurred_at DESC);
CREATE INDEX audit_log_resource_idx ON audit_log (resource_type, resource_id);
CREATE INDEX audit_log_actor_idx ON audit_log (actor_user_id, occurred_at DESC);

CREATE FUNCTION audit_log_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
    last record;
BEGIN
    -- Serializa inserções: o lock transacional só é liberado no COMMIT, então o
    -- próximo inseridor sempre enxerga o elo anterior já confirmado.
    PERFORM pg_advisory_xact_lock(hashtext('openfw.audit_log'));
    SELECT chain_seq, row_hash INTO last FROM openfw.audit_log ORDER BY chain_seq DESC LIMIT 1;
    NEW.chain_seq   := COALESCE(last.chain_seq, 0) + 1;
    NEW.prev_hash   := COALESCE(last.row_hash, '\x00'::bytea);
    NEW.occurred_at := clock_timestamp();
    NEW.row_hash    := sha256(
        NEW.prev_hash || convert_to(jsonb_build_array(
            NEW.chain_seq, NEW.occurred_at, NEW.actor_user_id, NEW.actor_username, NEW.actor_ip,
            NEW.action, NEW.resource_type, NEW.resource_id, NEW.before, NEW.after, NEW.revision_id
        )::text, 'UTF8'));
    RETURN NEW;
END
$$;
CREATE TRIGGER audit_log_chain BEFORE INSERT ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_chain();

CREATE FUNCTION audit_log_immutable() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_log é append-only (% bloqueado)', TG_OP;
END
$$;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log
    FOR EACH ROW EXECUTE FUNCTION audit_log_immutable();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- Verificação de integridade da cadeia (exposta na UI do Auditor).
CREATE FUNCTION audit_log_verify(OUT ok boolean, OUT first_bad_seq bigint, OUT rows_checked bigint)
LANGUAGE plpgsql STABLE AS $$
DECLARE
    r record;
    expected_prev bytea := '\x00'::bytea;
    calc bytea;
BEGIN
    ok := true; rows_checked := 0;
    FOR r IN SELECT * FROM openfw.audit_log ORDER BY chain_seq LOOP
        calc := sha256(
            r.prev_hash || convert_to(jsonb_build_array(
                r.chain_seq, r.occurred_at, r.actor_user_id, r.actor_username, r.actor_ip,
                r.action, r.resource_type, r.resource_id, r.before, r.after, r.revision_id
            )::text, 'UTF8'));
        rows_checked := rows_checked + 1;
        IF r.prev_hash <> expected_prev OR r.row_hash <> calc THEN
            ok := false; first_bad_seq := r.chain_seq;
            RETURN;
        END IF;
        expected_prev := r.row_hash;
    END LOOP;
END
$$;

-- Auditoria automática de alterações de configuração.
-- O backend define o ator no início de cada transação:
--   SET LOCAL openfw.actor_user_id = '42';
--   SET LOCAL openfw.actor_username = 'joao';
--   SET LOCAL openfw.actor_ip = '198.51.100.7';
CREATE FUNCTION audit_row_change() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = openfw, public, pg_temp AS $$
DECLARE
    v_before jsonb;
    v_after  jsonb;
    v_diff   jsonb;
    v_id     text;
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN v_before := redact_secrets(to_jsonb(OLD)); END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN v_after  := redact_secrets(to_jsonb(NEW)); END IF;

    IF TG_OP = 'UPDATE' THEN
        SELECT jsonb_object_agg(k, jsonb_build_object('old', v_before -> k, 'new', v_after -> k))
          INTO v_diff
          FROM jsonb_object_keys(v_after) AS k
         WHERE k <> 'updated_at' AND (v_before -> k) IS DISTINCT FROM (v_after -> k);
        IF v_diff IS NULL THEN
            RETURN NULL;   -- UPDATE sem mudança efetiva
        END IF;
    END IF;

    v_id := COALESCE(v_after ->> 'id', v_before ->> 'id');

    INSERT INTO audit_log (actor_user_id, actor_username, actor_ip, action, resource_type,
                           resource_id, before, after, diff, prev_hash, row_hash, chain_seq)
    VALUES (NULLIF(current_setting('openfw.actor_user_id', true), '')::bigint,
            COALESCE(NULLIF(current_setting('openfw.actor_username', true), ''), session_user),
            NULLIF(current_setting('openfw.actor_ip', true), '')::inet,
            lower(TG_OP), TG_TABLE_NAME, v_id, v_before, v_after, v_diff,
            '\x00', '\x00', 0);   -- valores reais preenchidos por audit_log_chain()

    -- Marca a working copy como "com alterações pendentes de aplicação".
    IF TG_ARGV[0] = 'config' THEN
        UPDATE config_state
           SET working_version = working_version + 1,
               working_changed_at = now(),
               has_pending_changes = true
         WHERE id = 1;
    END IF;
    RETURN NULL;
END
$$;

-- Liga updated_at + auditoria em todas as tabelas.
DO $$
DECLARE
    t text;
    -- Tabelas que compõem a working copy (alteram o snapshot aplicado pelo openfwd).
    config_tables text[] := ARRAY[
        'system_setting', 'network_interface', 'interface_address', 'zone', 'zone_interface', 'static_route',
        'alias', 'alias_entry', 'rate_limit_policy', 'geoip_policy', 'threat_protection',
        'fw_rule', 'nat_rule', 'ha_cluster', 'ha_node', 'ha_vip',
        'directory_server', 'directory_role_mapping', 'vpn_group_policy', 'ip_pool',
        'ipsec_connection', 'ipsec_child', 'wg_interface', 'wg_peer',
        'certificate_authority', 'certificate', 'acme_account', 'branding', 'branding_asset'];
    -- Tabelas auditadas que não exigem novo "Apply".
    other_tables text[] := ARRAY['app_user', 'api_token'];
BEGIN
    FOREACH t IN ARRAY config_tables || other_tables LOOP
        IF EXISTS (SELECT 1 FROM information_schema.columns
                    WHERE table_schema = 'openfw' AND table_name = t AND column_name = 'updated_at') THEN
            EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE ON openfw.%I FOR EACH ROW EXECUTE FUNCTION openfw.set_updated_at()',
                           t || '_updated_at', t);
        END IF;
        EXECUTE format('CREATE TRIGGER %I AFTER INSERT OR UPDATE OR DELETE ON openfw.%I FOR EACH ROW EXECUTE FUNCTION openfw.audit_row_change(%L)',
                       t || '_audit', t, CASE WHEN t = ANY (config_tables) THEN 'config' ELSE 'other' END);
    END LOOP;
END
$$;

-- -----------------------------------------------------------------------------
-- Permissões (princípio do menor privilégio)
-- -----------------------------------------------------------------------------
REVOKE ALL ON SCHEMA openfw FROM PUBLIC;
GRANT USAGE ON SCHEMA openfw TO openfw_app, openfw_daemon, openfw_readonly;

-- Leitura geral.
GRANT SELECT ON ALL TABLES IN SCHEMA openfw TO openfw_app, openfw_daemon;

-- Backend web: edita a working copy e cria revisões/jobs; nunca altera auditoria.
GRANT INSERT, UPDATE, DELETE ON
    system_setting, network_interface, interface_address, zone, zone_interface, static_route,
    alias, alias_entry, rate_limit_policy, geoip_policy, fw_rule, nat_rule,
    ha_node, ha_vip, directory_server, directory_group, directory_role_mapping,
    ip_pool, vpn_group_policy, ipsec_connection, ipsec_child, wg_interface, wg_peer,
    certificate_authority, certificate, acme_account, branding_asset,
    app_user, api_token, update_release
    TO openfw_app;
GRANT UPDATE ON threat_protection, ha_cluster, branding, config_state TO openfw_app;
GRANT INSERT ON config_revision, apply_job, update_job, ha_event TO openfw_app;
GRANT UPDATE (state, confirmed_by, confirmed_at) ON apply_job TO openfw_app;  -- confirmar Dead Man's Switch
GRANT INSERT ON audit_log TO openfw_app;  -- eventos lógicos (login, logout, export...)

-- openfwd: atualiza estado de execução, compila revisões, sincroniza AD/WG e grava telemetria.
GRANT UPDATE ON config_revision, apply_job, update_job, config_state, wg_ad_sync_run,
                directory_server, directory_group, certificate, wg_peer
    TO openfw_daemon;
GRANT INSERT ON wg_ad_sync_run, directory_group, ha_event, certificate, audit_log, fw_block_stat
    TO openfw_daemon;
GRANT UPDATE ON fw_block_stat TO openfw_daemon;   -- upsert de agregados
GRANT EXECUTE ON FUNCTION fw_block_stat_maintain(integer, integer) TO openfw_daemon;

-- Somente leitura para métricas/auditoria: nada de segredos.
GRANT SELECT ON
    network_interface, interface_address, zone, zone_interface, alias, alias_entry,
    fw_rule, nat_rule, config_revision, apply_job, ha_cluster, ha_node, ha_vip, ha_event,
    update_job, fw_block_stat, audit_log, wg_ad_sync_run
    TO openfw_readonly;
GRANT EXECUTE ON FUNCTION audit_log_verify() TO openfw_readonly, openfw_app;

-- Sequências de identity seguem as permissões de INSERT das tabelas.
GRANT USAGE ON ALL SEQUENCES IN SCHEMA openfw TO openfw_app, openfw_daemon;

-- -----------------------------------------------------------------------------
-- Dados iniciais
-- -----------------------------------------------------------------------------
INSERT INTO zone (name, description, default_policy, is_system) VALUES
    ('WAN',  'Internet / links externos',          'drop',   true),
    ('LAN',  'Rede interna',                       'accept', true),
    ('HA',   'Link dedicado de sincronismo do cluster', 'drop', true),
    ('MGMT', 'Rede de gerência (opcional)',        'drop',   true),
    ('DMZ',  'Servidores expostos (opcional)',     'drop',   true);

INSERT INTO system_setting (key, value, description) VALUES
    ('system.hostname',          '"openfw"',        'Hostname curto'),
    ('system.fqdn',              'null',            'FQDN do painel, ex.: firewall.empresa.com.br'),
    ('system.timezone',          '"America/Sao_Paulo"', 'Fuso horário'),
    ('system.dns_servers',       '[]',              'Resolvedores DNS'),
    ('system.ntp_servers',       '["0.debian.pool.ntp.org", "1.debian.pool.ntp.org"]', 'Servidores NTP'),
    ('firewall.deadman_default_seconds', '60',      'Temporizador padrão do auto-rollback'),
    ('updates.channel',          '"stable"',        'stable (releases) | testing (main)'),
    ('updates.repository',       '"efbecker/openfw"', 'Repositório GitHub de origem'),
    ('ad.sync_interval_minutes', '15',              'Intervalo da sincronização WireGuard x AD'),
    ('geoip.provider',           '"dbip-lite"',     'dbip-lite | maxmind-geolite2'),
    ('telemetry.retention_days', '30',              'Retenção dos agregados de bloqueio'),
    ('auth.require_totp_for_admin', 'true',         'Exigir 2FA para administradores');
