# migrations

Arquivos `NNNN_descricao.sql` aplicados em ordem por [`installer/migrate.sh`](../installer/migrate.sh),
cada um em uma única transação e como o role `openfw_owner`.

Regras:
1. Arquivo publicado nunca é editado. O runner compara o checksum e aborta se mudar.
2. Sem `BEGIN`/`COMMIT` no arquivo (o runner controla a transação).
3. Sempre backward-compatible (expand → migrar dados → contract em release posterior). Durante o
   rolling update em HA, o código antigo roda contra o schema novo.
4. Toda tabela nova de configuração deve entrar na lista de triggers de auditoria.
