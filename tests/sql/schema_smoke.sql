-- Smoke test do schema: rode contra um banco recém-migrado, como superusuário.
--   psql -v ON_ERROR_STOP=1 -d openfw -f tests/sql/schema_smoke.sql
-- Tudo roda numa transação revertida no final: o banco não é alterado.
\set ON_ERROR_STOP 1
BEGIN;
SET search_path = openfw, public;
CREATE ROLE smoke_web IN ROLE openfw_app;
SET ROLE smoke_web;
SET LOCAL openfw.actor_user_id = '1';
SET LOCAL openfw.actor_username = 'smoke';
SET LOCAL openfw.actor_ip = '198.51.100.7';

INSERT INTO network_interface (name, kind, role) VALUES ('t_wan', 'physical', 'wan'), ('t_lan', 'physical', 'lan');
INSERT INTO alias (name, kind) VALUES ('T_WEB', 'host');
INSERT INTO alias_entry (alias_id, address) SELECT id, '10.0.0.10' FROM alias WHERE name = 'T_WEB';
INSERT INTO fw_rule (chain, position, action, protocol, dst_port_from) VALUES ('FORWARD', 900, 'accept', 'tcp', 443), ('FORWARD', 901, 'drop', 'any', NULL);
-- Reordenação (swap) precisa passar graças à UNIQUE DEFERRABLE.
UPDATE fw_rule SET position = CASE position WHEN 900 THEN 901 ELSE 900 END WHERE position IN (900, 901);

DO $$
BEGIN
    -- Porta sem protocolo tcp/udp deve falhar.
    BEGIN
        INSERT INTO openfw.fw_rule (chain, position, action, protocol, dst_port_from) VALUES ('INPUT', 950, 'accept', 'any', 22);
        RAISE EXCEPTION 'esperava check_violation (porta com protocolo any)';
    EXCEPTION WHEN check_violation THEN NULL;
    END;
    -- Pools sobrepostos devem falhar.
    INSERT INTO openfw.ip_pool (name, network, range_start, range_end, used_by) VALUES ('t_a', '10.99.0.0/24', '10.99.0.10', '10.99.0.200', 'wireguard');
    BEGIN
        INSERT INTO openfw.ip_pool (name, network, range_start, range_end, used_by) VALUES ('t_b', '10.99.0.128/25', '10.99.0.130', '10.99.0.200', 'ipsec');
        RAISE EXCEPTION 'esperava exclusion_violation (pools sobrepostos)';
    EXCEPTION WHEN exclusion_violation THEN NULL;
    END;
    -- A aplicação não pode apagar auditoria.
    BEGIN
        DELETE FROM openfw.audit_log;
        RAISE EXCEPTION 'esperava insufficient_privilege (DELETE em audit_log)';
    EXCEPTION WHEN insufficient_privilege THEN NULL;
    END;
END
$$;

RESET ROLE;
DO $$
DECLARE v record;
BEGIN
    -- Nem o superusuário altera auditoria sem desligar triggers.
    BEGIN
        UPDATE openfw.audit_log SET action = 'x';
        RAISE EXCEPTION 'esperava bloqueio de UPDATE em audit_log';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE '%append-only%' THEN RAISE; END IF;
    END;
    -- Revisões são imutáveis.
    INSERT INTO openfw.config_revision (snapshot, snapshot_sha256) VALUES ('{}', sha256('{}'));
    BEGIN
        UPDATE openfw.config_revision SET snapshot = '{"x":1}';
        RAISE EXCEPTION 'esperava bloqueio de alteração do snapshot';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM NOT LIKE '%imutável%' THEN RAISE; END IF;
    END;
    -- Só um apply_job ativo por vez.
    INSERT INTO openfw.apply_job (revision_id) SELECT max(id) FROM openfw.config_revision;
    BEGIN
        INSERT INTO openfw.apply_job (revision_id) SELECT max(id) FROM openfw.config_revision;
        RAISE EXCEPTION 'esperava unique_violation (dois jobs ativos)';
    EXCEPTION WHEN unique_violation THEN NULL;
    END;
    -- Auditoria capturou o swap com ator e diff, e a cadeia está íntegra.
    SELECT * INTO v FROM openfw.audit_log WHERE resource_type = 'fw_rule' AND action = 'update' ORDER BY chain_seq DESC LIMIT 1;
    IF v.actor_username <> 'smoke' OR v.actor_ip <> '198.51.100.7'::inet OR NOT (v.diff ? 'position') THEN
        RAISE EXCEPTION 'auditoria incompleta: %', row_to_json(v);
    END IF;
    IF NOT (SELECT ok FROM openfw.audit_log_verify()) THEN
        RAISE EXCEPTION 'cadeia de hash da auditoria inválida';
    END IF;
    IF NOT (SELECT has_pending_changes FROM openfw.config_state) THEN
        RAISE EXCEPTION 'config_state deveria indicar alterações pendentes';
    END IF;
    RAISE NOTICE 'schema_smoke: OK';
END
$$;
ROLLBACK;
