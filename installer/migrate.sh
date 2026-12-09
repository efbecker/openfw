#!/usr/bin/env bash
# =============================================================================
# OpenFW - runner de migrations do PostgreSQL
#
# Uso: installer/migrate.sh [diretório_de_migrations]
#
# * Executa como o usuário de SO "postgres" (peer auth) e faz SET ROLE openfw_owner,
#   para que todos os objetos pertençam ao role dono.
# * Cada arquivo NNNN_nome.sql roda em uma única transação junto com o registro em
#   openfw.schema_migration: ou aplica inteiro, ou nada muda.
# * Idempotente: versões já registradas são puladas. Se o checksum de um arquivo já
#   aplicado mudou, aborta (migrations publicadas nunca devem ser editadas).
# * Recusa rodar em réplica (hot standby): em HA as migrations rodam só no Master.
# =============================================================================
set -Eeuo pipefail

MIGRATIONS_DIR="${1:-/opt/openfw/current/migrations}"
DB_NAME="${OPENFW_DB_NAME:-openfw}"
APP_VERSION="${OPENFW_VERSION:-unknown}"

psql_q() {
    runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 -d "$DB_NAME" "$@"
}

[[ -d "$MIGRATIONS_DIR" ]] || { echo "migrate: diretório não encontrado: $MIGRATIONS_DIR" >&2; exit 1; }

if [[ "$(psql_q -c 'SELECT pg_is_in_recovery()')" == "t" ]]; then
    echo "migrate: este nó é hot standby (read-only); migrations rodam somente no Master." >&2
    exit 0
fi

has_table="$(psql_q -c "SELECT to_regclass('openfw.schema_migration') IS NOT NULL")"

shopt -s nullglob
files=("$MIGRATIONS_DIR"/[0-9][0-9][0-9][0-9]_*.sql)
shopt -u nullglob
[[ ${#files[@]} -gt 0 ]] || { echo "migrate: nenhuma migration em $MIGRATIONS_DIR"; exit 0; }

applied=0
for file in "${files[@]}"; do
    base="$(basename "$file" .sql)"
    version="${base%%_*}"
    name="${base#*_}"
    checksum="$(sha256sum "$file" | cut -d' ' -f1)"

    if [[ "$has_table" == "t" ]]; then
        existing="$(psql_q -c "SELECT checksum FROM openfw.schema_migration WHERE version = '$version'")"
        if [[ -n "$existing" ]]; then
            if [[ "$existing" != "$checksum" ]]; then
                echo "migrate: ERRO: $base já foi aplicada com checksum diferente ($existing)." >&2
                exit 1
            fi
            continue
        fi
    fi

    echo "migrate: aplicando $base"
    {
        echo "SET ROLE openfw_owner;"
        cat "$file"
        echo
        echo "INSERT INTO openfw.schema_migration (version, name, checksum, app_version)"
        echo "VALUES ('$version', '$name', '$checksum', '$APP_VERSION');"
    } | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 --single-transaction -d "$DB_NAME"
    has_table="t"
    applied=$((applied + 1))
done

echo "migrate: $applied migration(s) aplicada(s)."
