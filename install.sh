#!/usr/bin/env bash
# =============================================================================
#  OpenFW - instalador (Debian 13 "trixie" ou posterior)
#
#  curl -fsSL https://raw.githubusercontent.com/efbecker/openfw/main/install.sh | sudo bash
#
#  Idempotente: pode ser executado novamente com segurança. Respostas anteriores
#  ficam em /etc/openfw/install.env e são reaproveitadas como padrão.
#
#  Modo não interativo (automação / cloud-init):
#    curl -fsSL .../install.sh | sudo OPENFW_UNATTENDED=1 OPENFW_MODE=standalone \
#         OPENFW_WAN_IF=enp1s0 OPENFW_LAN_IF=enp2s0 bash
#
#  Variáveis aceitas (todas opcionais no modo interativo):
#    OPENFW_REPO        owner/repo no GitHub          (padrão: efbecker/openfw)
#    OPENFW_REF         tag/branch a instalar         (padrão: última release; senão main)
#    OPENFW_MODE        standalone | ha
#    OPENFW_WAN_IF / OPENFW_LAN_IF / OPENFW_HA_IF / OPENFW_MGMT_IF / OPENFW_DMZ_IF
#    OPENFW_HA_NODE     primary | secondary
#    OPENFW_HA_SYNC_IP  IP/prefixo deste nó na HA/SYNC  (ex.: 10.255.255.1/30)
#    OPENFW_HA_PEER_IP  IP do par na HA/SYNC           (ex.: 10.255.255.2)
#    OPENFW_SKIP_FIREWALL=1  não aplica a política base anti-lockout
# =============================================================================

# Tudo fica dentro de main(), chamada na última linha: se o download via curl for
# interrompido no meio, o bash não executa um script parcial.

set -Eeuo pipefail
umask 027

readonly OPENFW_REPO="${OPENFW_REPO:-efbecker/openfw}"
readonly INSTALL_ROOT="/opt/openfw"
readonly ETC_DIR="/etc/openfw"
readonly STATE_FILE="${ETC_DIR}/install.env"
readonly LOG_DIR="/var/log/openfw"
readonly LOG_FILE="${LOG_DIR}/install.log"
readonly MIN_DEBIAN_MAJOR=13
readonly WEB_USER="openfw-web"
readonly DB_NAME="openfw"
readonly BACKEND_ADDR="127.0.0.1:8080"

# Pacotes do appliance. Validar a lista numa VM Debian 13 limpa a cada release.
readonly PKGS_BASE=(ca-certificates curl git gnupg openssl jq iproute2 ethtool sudo
                    python3 python3-venv python3-jinja2 python3-psycopg python3-psycopg-pool
                    python3-fastapi python3-uvicorn python3-multipart python3-itsdangerous
                    python3-argon2 python3-pyotp python3-qrcode python3-ldap3
                    python3-cryptography python3-maxminddb)
readonly PKGS_FW=(iptables ipset conntrack ulogd2 ulogd2-json)
readonly PKGS_WEB=(apache2)
readonly PKGS_DB=(postgresql postgresql-contrib)
readonly PKGS_VPN=(strongswan-swanctl charon-systemd libcharon-extra-plugins wireguard-tools freeradius freeradius-ldap)
readonly PKGS_HA=(keepalived conntrackd)
readonly PKGS_CERT=(certbot python3-certbot-dns-cloudflare)

# ----------------------------------------------------------------------------
# Saída / log
# ----------------------------------------------------------------------------
if [[ -t 1 ]]; then
    C_RED=$'\e[31m'; C_GRN=$'\e[32m'; C_YLW=$'\e[33m'; C_BLU=$'\e[36m'; C_BLD=$'\e[1m'; C_RST=$'\e[0m'
else
    C_RED=""; C_GRN=""; C_YLW=""; C_BLU=""; C_BLD=""; C_RST=""
fi
log()  { printf '%s[openfw]%s %s\n' "$C_BLU" "$C_RST" "$*"; }
ok()   { printf '%s[  ok  ]%s %s\n' "$C_GRN" "$C_RST" "$*"; }
warn() { printf '%s[ aviso]%s %s\n' "$C_YLW" "$C_RST" "$*" >&2; }
die()  { printf '%s[ erro ]%s %s\n' "$C_RED" "$C_RST" "$*" >&2; exit 1; }
step() { printf '\n%s==> %s%s\n' "$C_BLD" "$*" "$C_RST"; }

on_error() {
    local rc=$? line=${BASH_LINENO[0]:-?}
    printf '%s[ erro ]%s falha (código %s) perto da linha %s. Log completo: %s\n' \
        "$C_RED" "$C_RST" "$rc" "$line" "$LOG_FILE" >&2
    printf 'O instalador é idempotente: corrija o problema e execute-o novamente.\n' >&2
}
trap on_error ERR

# ----------------------------------------------------------------------------
# Entrada interativa (funciona com "curl | bash": lê de /dev/tty)
# ----------------------------------------------------------------------------
UNATTENDED="${OPENFW_UNATTENDED:-0}"

tty_ok() { [[ -r /dev/tty && -w /dev/tty ]] && { : </dev/tty; } 2>/dev/null; }

# ask VAR "Pergunta" "padrão" [optional]
ask() {
    local __var="$1" __prompt="$2" __def="${3:-}" __optional="${4:-}" __ans=""
    if [[ "$UNATTENDED" == "1" ]]; then
        if [[ -z "$__def" && -z "$__optional" ]]; then
            die "Modo não interativo: valor obrigatório ausente para '$__prompt' (${__var})."
        fi
        printf -v "$__var" '%s' "$__def"; return 0
    fi
    if [[ -n "$__def" ]]; then
        read -r -p "  $__prompt [$__def]: " __ans </dev/tty || true
    else
        read -r -p "  $__prompt: " __ans </dev/tty || true
    fi
    printf -v "$__var" '%s' "${__ans:-$__def}"
}

confirm() {
    local prompt="$1" def="${2:-n}" ans
    [[ "$UNATTENDED" == "1" ]] && { [[ "$def" == "s" ]]; return; }
    read -r -p "  $prompt [$( [[ $def == s ]] && echo S/n || echo s/N )]: " ans </dev/tty || true
    ans="${ans:-$def}"
    [[ "${ans,,}" =~ ^(s|sim|y|yes)$ ]]
}

# ----------------------------------------------------------------------------
# Permissões: o script roda com umask 027 (arquivos 0640 root:root). Todo arquivo
# lido por outro usuário (postgres, www-data, openfw-web) ou que é config pública
# do sistema precisa de dono/modo explícitos via fix_perms.
# ----------------------------------------------------------------------------
fix_perms() {   # fix_perms modo dono:grupo arquivo...
    local mode="$1" owner="$2"; shift 2
    chown "$owner" "$@"
    chmod "$mode" "$@"
}

# ----------------------------------------------------------------------------
# Validação IPv4 em bash puro (antes de instalar qualquer pacote)
# ----------------------------------------------------------------------------
ip4_to_int() {
    local IFS=. a b c d
    read -r a b c d <<<"$1"
    echo $(( (a << 24) + (b << 16) + (c << 8) + d ))
}

valid_ip4() {
    local ip="$1" IFS=. o
    [[ "$ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || return 1
    for o in $ip; do (( 10#$o <= 255 )) || return 1; done
}

valid_ip4_cidr() {
    local ip="${1%/*}" pfx="${1#*/}"
    [[ "$1" == */* ]] && valid_ip4 "$ip" && [[ "$pfx" =~ ^[0-9]{1,2}$ ]] && (( pfx >= 8 && pfx <= 32 ))
}

# same_subnet 10.0.0.1/30 10.0.0.2
same_subnet() {
    local ip="${1%/*}" pfx="${1#*/}" other="$2" mask
    mask=$(( pfx == 0 ? 0 : (0xFFFFFFFF << (32 - pfx)) & 0xFFFFFFFF ))
    (( ($(ip4_to_int "$ip") & mask) == ($(ip4_to_int "$other") & mask) ))
}

# ----------------------------------------------------------------------------
# 1. Pré-requisitos
# ----------------------------------------------------------------------------
preflight() {
    step "Verificando pré-requisitos"
    [[ $EUID -eq 0 ]] || die "Execute como root (use: curl ... | sudo bash)."
    [[ -n "${BASH_VERSION:-}" ]] || die "Este instalador requer bash."
    command -v systemctl >/dev/null || die "systemd é obrigatório."

    [[ -r /etc/os-release ]] || die "/etc/os-release ausente: sistema não suportado."
    # shellcheck disable=SC1091
    . /etc/os-release
    [[ "${ID:-}" == "debian" ]] || die "Somente Debian é suportado (detectado: ${ID:-?})."
    local major="${VERSION_ID%%.*}"
    if [[ -z "$major" ]]; then
        # testing/sid não têm VERSION_ID; aceita se o codename for trixie ou posterior conhecido.
        case "${VERSION_CODENAME:-}" in
            trixie|forky|duke|sid) major=$MIN_DEBIAN_MAJOR ;;
            *) die "Não foi possível determinar a versão do Debian." ;;
        esac
    fi
    (( major >= MIN_DEBIAN_MAJOR )) || die "Debian ${MIN_DEBIAN_MAJOR}+ é obrigatório (detectado: ${PRETTY_NAME:-$VERSION_ID})."

    case "$(dpkg --print-architecture)" in
        amd64|arm64) ;;
        *) die "Arquitetura não suportada: $(dpkg --print-architecture) (suportadas: amd64, arm64)." ;;
    esac

    local mem_mb disk_mb
    mem_mb=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) / 1024 ))
    disk_mb=$(df -Pm / | awk 'NR==2 {print $4}')
    (( mem_mb >= 1800 )) || warn "RAM detectada: ${mem_mb} MiB. Recomendado: 2 GiB ou mais."
    (( disk_mb >= 4096 )) || die "Espaço livre em / insuficiente: ${disk_mb} MiB (mínimo 4 GiB)."

    if [[ "$UNATTENDED" != "1" ]] && ! tty_ok; then
        die "Sem terminal interativo. Use OPENFW_UNATTENDED=1 com as variáveis OPENFW_* (veja o cabeçalho do script)."
    fi

    curl -fsS --max-time 10 -o /dev/null "https://api.github.com" \
        || die "Sem acesso HTTPS a api.github.com. Verifique DNS/rota padrão/proxy."
    ok "Debian ${VERSION_ID:-$VERSION_CODENAME} ($(dpkg --print-architecture)), ${mem_mb} MiB RAM, ${disk_mb} MiB livres"
}

acquire_lock() {
    exec 9>/run/openfw-install.lock
    flock -n 9 || die "Outra instalação do OpenFW já está em execução."
}

load_previous_answers() {
    if [[ -r "$STATE_FILE" ]]; then
        # shellcheck disable=SC1090
        . "$STATE_FILE"
        log "Reaproveitando respostas de uma instalação anterior (${STATE_FILE})."
    fi
}

# ----------------------------------------------------------------------------
# 2. Detecção de interfaces
# ----------------------------------------------------------------------------
declare -a NICS=()
declare -A NIC_MAC=() NIC_STATE=() NIC_DRIVER=() NIC_SPEED=() NIC_ADDR=()

detect_nics() {
    step "Detectando interfaces de rede"
    local path name
    for path in /sys/class/net/*; do
        name="$(basename "$path")"
        # Somente NICs físicas (têm "device"); ignora lo, bridges, veth, wg, docker, etc.
        [[ -e "$path/device" ]] || continue
        [[ -d "$path/wireless" ]] && continue
        NICS+=("$name")
        NIC_MAC[$name]="$(cat "$path/address" 2>/dev/null || echo '?')"
        NIC_STATE[$name]="$(cat "$path/operstate" 2>/dev/null || echo '?')"
        NIC_DRIVER[$name]="$(basename "$(readlink -f "$path/device/driver" 2>/dev/null)" 2>/dev/null || echo '?')"
        local spd; spd="$(cat "$path/speed" 2>/dev/null || true)"
        NIC_SPEED[$name]="$([[ "$spd" =~ ^[0-9]+$ && $spd -gt 0 ]] && echo "${spd}Mb/s" || echo '-')"
        NIC_ADDR[$name]="$(ip -4 -o addr show dev "$name" 2>/dev/null | awk '{print $4}' | paste -sd, - || true)"
    done

    (( ${#NICS[@]} > 0 )) || die "Nenhuma interface física detectada."

    printf '\n  %-4s %-16s %-19s %-6s %-9s %-10s %s\n' "#" "INTERFACE" "MAC" "LINK" "VELOC." "DRIVER" "IPv4 ATUAL"
    local i=1 n
    for n in "${NICS[@]}"; do
        printf '  %-4s %-16s %-19s %-6s %-9s %-10s %s\n' "$i" "$n" "${NIC_MAC[$n]}" "${NIC_STATE[$n]}" \
            "${NIC_SPEED[$n]}" "${NIC_DRIVER[$n]}" "${NIC_ADDR[$n]:--}"
        i=$((i + 1))
    done
    echo

    detect_ssh_clients
}

# Sessões SSH ativas: sugeridas como LAN/MGMT e protegidas pelo anti-lockout.
# Não dá para confiar em $SSH_CONNECTION: o sudo remove essa variável do ambiente.
# Por isso lemos as conexões estabelecidas na porta local do sshd.
SSH_CLIENT_IPS=()
SSH_CLIENT_IP=""
SSH_IF=""
detect_ssh_clients() {
    local ports peer ip
    ports="$(ss -Htlnp 2>/dev/null | awk '/"sshd/ {n=split($4,a,":"); print a[n]}' | sort -u | paste -sd' ' - || true)"
    [[ -n "$ports" ]] || ports="22"
    local p filter=""
    for p in $ports; do filter+="${filter:+ or }sport = :$p"; done
    while read -r peer; do
        ip="${peer%:*}"; ip="${ip#[}"; ip="${ip%]}"; ip="${ip#::ffff:}"
        valid_ip4 "$ip" || continue
        [[ " ${SSH_CLIENT_IPS[*]} " == *" $ip "* ]] || SSH_CLIENT_IPS+=("$ip")
    done < <(ss -Htn state established "( $filter )" 2>/dev/null | awk '{print $4}' || true)
    SSH_PORTS="$ports"
    if (( ${#SSH_CLIENT_IPS[@]} > 0 )); then
        SSH_CLIENT_IP="${SSH_CLIENT_IPS[0]}"
        SSH_IF="$(ip -o route get "$SSH_CLIENT_IP" 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' || true)"
        warn "Sessões SSH ativas de: ${SSH_CLIENT_IPS[*]} (interface ${SSH_IF:-?}). Elas continuarão liberadas."
    fi
}

nic_exists() { local n; for n in "${NICS[@]}"; do [[ "$n" == "$1" ]] && return 0; done; return 1; }

# pick_nic VAR "Papel" "padrão" [opcional]
pick_nic() {
    local __var="$1" label="$2" def="$3" optional="${4:-}" ans used
    while true; do
        ask ans "Interface ${label}${optional:+ (vazio = nenhuma)}" "$def" "$optional"
        if [[ -z "$ans" && -n "$optional" ]]; then printf -v "$__var" ''; return; fi
        # Aceita número da tabela ou nome.
        if [[ "$ans" =~ ^[0-9]+$ ]] && (( ans >= 1 && ans <= ${#NICS[@]} )); then ans="${NICS[$((ans - 1))]}"; fi
        if ! nic_exists "$ans"; then
            warn "Interface inválida: '$ans'."; [[ "$UNATTENDED" == "1" ]] && exit 1; continue
        fi
        for used in "${WAN_IF:-}" "${LAN_IF:-}" "${HA_IF:-}" "${MGMT_IF:-}" "${DMZ_IF:-}"; do
            if [[ -n "$used" && "$used" == "$ans" ]]; then
                warn "'$ans' já foi atribuída a outro papel."; [[ "$UNATTENDED" == "1" ]] && exit 1; continue 2
            fi
        done
        printf -v "$__var" '%s' "$ans"; return
    done
}

# ----------------------------------------------------------------------------
# 3. Assistente de rede
# ----------------------------------------------------------------------------
network_wizard() {
    step "Assistente de rede"
    local nic_count=${#NICS[@]}

    MODE="${OPENFW_MODE:-${MODE:-}}"
    if [[ -z "$MODE" ]]; then
        if (( nic_count >= 3 )); then
            echo "  Modos disponíveis:"
            echo "    standalone - 2+ interfaces (WAN, LAN [, MGMT/DMZ])"
            echo "    ha         - 3+ interfaces (WAN, LAN, HA/SYNC [, MGMT/DMZ]) - cluster ativo-passivo"
            ask MODE "Modo de operação" "standalone"
        else
            MODE="standalone"
        fi
    fi
    case "$MODE" in
        standalone) (( nic_count >= 2 )) || die "Standalone exige no mínimo 2 interfaces físicas (detectadas: $nic_count)." ;;
        ha)         (( nic_count >= 3 )) || die "HA exige no mínimo 3 interfaces físicas: WAN, LAN e HA/SYNC (detectadas: $nic_count)." ;;
        *)          die "Modo inválido: '$MODE' (use standalone ou ha)." ;;
    esac

    WAN_IF=""; LAN_IF=""; HA_IF=""; MGMT_IF=""; DMZ_IF=""
    local prev_wan="${OPENFW_WAN_IF:-${SAVED_WAN_IF:-${NICS[0]}}}"
    local prev_lan="${OPENFW_LAN_IF:-${SAVED_LAN_IF:-${SSH_IF:-${NICS[1]}}}}"
    pick_nic WAN_IF "WAN (Internet)" "$prev_wan"
    pick_nic LAN_IF "LAN (rede interna)" "$prev_lan"
    if [[ "$MODE" == "ha" ]]; then
        pick_nic HA_IF "HA/SYNC (link dedicado entre os nós)" "${OPENFW_HA_IF:-${SAVED_HA_IF:-${NICS[2]}}}"
    fi
    local ha_count=0
    [[ "$MODE" == "ha" ]] && ha_count=1
    local remaining=$(( nic_count - 2 - ha_count ))
    if (( remaining > 0 )); then
        pick_nic MGMT_IF "MGMT (gerência dedicada, opcional)" "${OPENFW_MGMT_IF:-${SAVED_MGMT_IF:-}}" optional
        if (( remaining > 1 )) || [[ -z "$MGMT_IF" ]]; then
            pick_nic DMZ_IF "DMZ (opcional)" "${OPENFW_DMZ_IF:-${SAVED_DMZ_IF:-}}" optional
        fi
    fi

    if [[ -n "$SSH_IF" && "$SSH_IF" == "$WAN_IF" ]]; then
        warn "Você está conectado pela interface escolhida como WAN. O acesso SSH de ${SSH_CLIENT_IP} será mantido pelo anti-lockout,"
        warn "mas o painel ficará acessível apenas pela LAN/MGMT."
    fi
    [[ -n "${NIC_ADDR[$LAN_IF]:-}" ]] || warn "A LAN (${LAN_IF}) não tem IPv4 configurado. Configure-o antes de acessar o painel."

    if [[ "$MODE" == "ha" ]]; then ha_wizard; fi
}

ha_wizard() {
    step "Parâmetros do cluster HA"
    HA_NODE="${OPENFW_HA_NODE:-${SAVED_HA_NODE:-}}"
    ask HA_NODE "Papel deste nó (primary = Master inicial, secondary = Backup)" "${HA_NODE:-primary}"
    [[ "$HA_NODE" =~ ^(primary|secondary)$ ]] || die "Papel inválido: '$HA_NODE'."

    local def_sync def_peer
    if [[ "$HA_NODE" == "primary" ]]; then def_sync="10.255.255.1/30"; def_peer="10.255.255.2"
    else                                  def_sync="10.255.255.2/30"; def_peer="10.255.255.1"; fi

    while true; do
        ask HA_SYNC_IP "IP/prefixo deste nó na HA/SYNC (${HA_IF})" "${OPENFW_HA_SYNC_IP:-${SAVED_HA_SYNC_IP:-$def_sync}}"
        valid_ip4_cidr "$HA_SYNC_IP" && break
        warn "Formato inválido. Use IP/prefixo, ex.: $def_sync"; [[ "$UNATTENDED" == "1" ]] && exit 1
    done
    local pfx="${HA_SYNC_IP#*/}"
    (( pfx >= 24 )) || warn "Prefixo /$pfx é grande para um link de sincronismo. Recomenda-se /30 ponto a ponto ou VLAN isolada."

    while true; do
        ask HA_PEER_IP "IP do outro nó na HA/SYNC" "${OPENFW_HA_PEER_IP:-${SAVED_HA_PEER_IP:-$def_peer}}"
        if ! valid_ip4 "$HA_PEER_IP"; then warn "IP inválido."
        elif [[ "$HA_PEER_IP" == "${HA_SYNC_IP%/*}" ]]; then warn "O IP do par não pode ser igual ao deste nó."
        elif ! same_subnet "$HA_SYNC_IP" "$HA_PEER_IP"; then warn "O par precisa estar na mesma sub-rede ($HA_SYNC_IP)."
        else break; fi
        [[ "$UNATTENDED" == "1" ]] && exit 1
    done

    # A HA/SYNC não pode ter sobreposição com a LAN.
    local lan_cidr
    for lan_cidr in ${NIC_ADDR[$LAN_IF]//,/ }; do
        if same_subnet "$lan_cidr" "${HA_SYNC_IP%/*}"; then
            die "A rede HA/SYNC (${HA_SYNC_IP}) sobrepõe a LAN (${lan_cidr}). Use uma rede dedicada."
        fi
    done
    HA_NODE_ID=$([[ "$HA_NODE" == "primary" ]] && echo 1 || echo 2)
}

show_summary() {
    step "Resumo"
    printf '  %-12s %s\n' "Modo:" "$MODE" "WAN:" "$WAN_IF" "LAN:" "$LAN_IF"
    [[ -n "$HA_IF" ]]   && printf '  %-12s %s\n' "HA/SYNC:" "$HA_IF ($HA_SYNC_IP, par $HA_PEER_IP, nó $HA_NODE)"
    [[ -n "$MGMT_IF" ]] && printf '  %-12s %s\n' "MGMT:" "$MGMT_IF"
    [[ -n "$DMZ_IF" ]]  && printf '  %-12s %s\n' "DMZ:" "$DMZ_IF"
    printf '  %-12s %s\n' "Versão:" "$OPENFW_REF ($OPENFW_REPO)"
    echo
    echo "  O instalador NÃO altera o endereçamento de WAN/LAN (isso será feito pelo painel)."
    [[ "$MODE" == "ha" ]] && echo "  Apenas a interface HA/SYNC (${HA_IF}) será configurada agora."
    echo
    confirm "Prosseguir com a instalação?" s || die "Instalação cancelada pelo usuário."

    install -d -m 0750 "$ETC_DIR"
    cat >"$STATE_FILE" <<EOF
# Gerado pelo install.sh em $(date -Is). Reaproveitado em reexecuções.
MODE=$MODE
SAVED_WAN_IF=$WAN_IF
SAVED_LAN_IF=$LAN_IF
SAVED_HA_IF=$HA_IF
SAVED_MGMT_IF=$MGMT_IF
SAVED_DMZ_IF=$DMZ_IF
SAVED_HA_NODE=${HA_NODE:-}
SAVED_HA_SYNC_IP=${HA_SYNC_IP:-}
SAVED_HA_PEER_IP=${HA_PEER_IP:-}
EOF
    chmod 0640 "$STATE_FILE"
}

# ----------------------------------------------------------------------------
# 4. Pacotes
# ----------------------------------------------------------------------------
resolve_ref() {
    if [[ -n "${OPENFW_REF:-}" ]]; then return; fi
    OPENFW_REF="$(curl -fsS --max-time 15 "https://api.github.com/repos/${OPENFW_REPO}/releases/latest" 2>/dev/null \
                  | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1 || true)"
    if [[ -z "$OPENFW_REF" ]]; then
        OPENFW_REF="main"
        warn "Nenhuma release publicada ainda; instalando o branch 'main' (canal Testing)."
    fi
}

install_packages() {
    step "Instalando pacotes"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    local pkgs=("${PKGS_BASE[@]}" "${PKGS_FW[@]}" "${PKGS_WEB[@]}" "${PKGS_DB[@]}" "${PKGS_VPN[@]}" "${PKGS_CERT[@]}")
    [[ "$MODE" == "ha" ]] && pkgs+=("${PKGS_HA[@]}")
    apt-get install -y -qq --no-install-recommends "${pkgs[@]}"

    # Os serviços são controlados pelo openfwd; não devem subir com configs padrão da distro.
    local svc
    for svc in strongswan freeradius keepalived conntrackd ulogd2; do
        systemctl disable --now "$svc" >/dev/null 2>&1 || true
    done

    # Garante o backend nft do iptables (padrão no trixie, mas pode ter sido alterado).
    update-alternatives --set iptables  /usr/sbin/iptables-nft  >/dev/null
    update-alternatives --set ip6tables /usr/sbin/ip6tables-nft >/dev/null
    iptables --version | grep -q 'nf_tables' || die "iptables não está usando o backend nf_tables."
    ok "Pacotes instalados; iptables: $(iptables --version)"
}

# ----------------------------------------------------------------------------
# 5. Usuários, diretórios, código e segredos
# ----------------------------------------------------------------------------
setup_users_and_dirs() {
    step "Criando usuários e diretórios"
    if ! id "$WEB_USER" >/dev/null 2>&1; then
        useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin "$WEB_USER"
    fi
    install -d -m 0755 -o root -g root           "$INSTALL_ROOT" "$INSTALL_ROOT/releases"
    install -d -m 0750 -o root -g "$WEB_USER"    "$ETC_DIR"
    install -d -m 0700 -o root -g root           "$ETC_DIR/secrets"
    install -d -m 0750 -o root -g ssl-cert       "$ETC_DIR/tls"
    # /var/lib/openfw precisa ser atravessável pelo www-data (desafio ACME HTTP-01).
    install -d -m 0755 -o root -g root           /var/lib/openfw
    install -d -m 0750 -o root -g root           /var/lib/openfw/geoip /var/lib/openfw/snapshots
    install -d -m 0755 -o root -g root           /var/lib/openfw/acme/.well-known/acme-challenge
    install -d -m 0750 -o root -g adm            "$LOG_DIR"
    ok "Usuário ${WEB_USER} e diretórios prontos"
}

fetch_code() {
    step "Baixando OpenFW ${OPENFW_REF}"
    local dest="$INSTALL_ROOT/releases/$OPENFW_REF"
    if [[ -d "$dest/.git" ]]; then
        git -C "$dest" fetch -q --depth 1 origin "$OPENFW_REF"
        git -C "$dest" reset -q --hard FETCH_HEAD
    else
        rm -rf "$dest.tmp"
        git clone -q --depth 1 --branch "$OPENFW_REF" "https://github.com/${OPENFW_REPO}.git" "$dest.tmp"
        mv "$dest.tmp" "$dest"
    fi
    # Código é público e precisa ser lido por openfw-web (backend) e www-data (estáticos).
    chown -R root:root "$dest"
    chmod -R u=rwX,go=rX "$dest"
    # TODO(fase 2): verificar assinatura da tag (minisign) antes de ativar.
    ln -sfn "$dest" "$INSTALL_ROOT/current.new" && mv -Tf "$INSTALL_ROOT/current.new" "$INSTALL_ROOT/current"
    OPENFW_COMMIT="$(git -C "$dest" rev-parse HEAD)"
    ok "Código em $dest (commit ${OPENFW_COMMIT:0:12})"
}

gen_secret() {   # gen_secret arquivo bytes modo grupo
    local file="$1" bytes="$2" mode="$3" group="$4"
    if [[ ! -s "$file" ]]; then
        head -c "$bytes" /dev/urandom >"$file"
    fi
    chown "root:$group" "$file"; chmod "$mode" "$file"
}

setup_secrets() {
    step "Gerando segredos locais"
    gen_secret "$ETC_DIR/secrets/master.key" 32 0600 root          # AES-256-GCM (somente openfwd)
    gen_secret "$ETC_DIR/ipc.key"            32 0640 "$WEB_USER"   # HMAC do socket web -> openfwd
    gen_secret "$ETC_DIR/session.key"        64 0640 "$WEB_USER"   # assinatura de sessões stateless
    [[ "$MODE" == "ha" && "$HA_NODE" == "secondary" ]] && \
        warn "Nó secondary: a master.key e a session.key serão substituídas pelas do primary no pareamento HA."
    ok "Segredos presentes em ${ETC_DIR} (nunca são sobrescritos em reexecuções)"
}

write_config() {
    cat >"$ETC_DIR/openfw.conf" <<EOF
# OpenFW - configuração de bootstrap (gerada pelo install.sh).
# Somente o mínimo para o daemon subir. Todo o resto está no PostgreSQL.
[node]
mode = $MODE
node_id = ${HA_NODE_ID:-0}
ha_role = ${HA_NODE:-standalone}

[interfaces]
wan = $WAN_IF
lan = $LAN_IF
ha_sync = $HA_IF
mgmt = $MGMT_IF
dmz = $DMZ_IF

[ha]
sync_address = ${HA_SYNC_IP:-}
peer_address = ${HA_PEER_IP:-}

[database]
dsn = postgresql:///$DB_NAME?host=/var/run/postgresql

[daemon]
socket = /run/openfw/openfwd.sock
deadman_default_seconds = 60

[web]
listen = $BACKEND_ADDR
EOF
    chown "root:$WEB_USER" "$ETC_DIR/openfw.conf"; chmod 0640 "$ETC_DIR/openfw.conf"
}

# ----------------------------------------------------------------------------
# 6. PostgreSQL
# ----------------------------------------------------------------------------
pg_exec() { runuser -u postgres -- psql -X -q -At -v ON_ERROR_STOP=1 "$@"; }

setup_postgres() {
    step "Configurando PostgreSQL"
    systemctl enable --now postgresql >/dev/null
    local ver conf_dir
    ver="$(pg_lsclusters -h | awk 'NR==1 {print $1}')"
    [[ -n "$ver" ]] || die "Nenhum cluster PostgreSQL encontrado (pg_lsclusters)."
    conf_dir="/etc/postgresql/$ver/main"

    cat >"$conf_dir/conf.d/90-openfw.conf" <<EOF
# OpenFW (gerado pelo install.sh)
listen_addresses = 'localhost'         # o pareamento HA adiciona o IP da HA/SYNC
password_encryption = scram-sha-256
# TLS (ssl = on) só é ligado no pareamento HA, com ssl_cert_file/ssl_key_file explícitos
# da CA interna. Ligar aqui quebra o start quando o cluster foi criado sem o
# certificado snakeoil (o postgresql.conf fica sem ssl_cert_file).
wal_level = replica
max_wal_senders = 5
max_replication_slots = 5
wal_keep_size = '512MB'
hot_standby = on
hot_standby_feedback = on
log_connections = on
log_disconnections = on
EOF
    fix_perms 0644 postgres:postgres "$conf_dir/conf.d/90-openfw.conf"

    # pg_hba/pg_ident: substitui os arquivos da distro (backup único na primeira vez).
    local tpl="$INSTALL_ROOT/current/templates/postgresql"
    [[ -f "$conf_dir/pg_hba.conf.dist" ]]   || cp -a "$conf_dir/pg_hba.conf"   "$conf_dir/pg_hba.conf.dist"
    [[ -f "$conf_dir/pg_ident.conf.dist" ]] || cp -a "$conf_dir/pg_ident.conf" "$conf_dir/pg_ident.conf.dist"
    install -m 0640 -o postgres -g postgres "$tpl/pg_hba.openfw.conf"   "$conf_dir/pg_hba.conf"
    install -m 0640 -o postgres -g postgres "$tpl/pg_ident.openfw.conf" "$conf_dir/pg_ident.conf"
    if ! systemctl restart "postgresql@${ver}-main"; then
        warn "PostgreSQL não subiu com a configuração do OpenFW. Diagnóstico:"
        journalctl -u "postgresql@${ver}-main" -n 20 --no-pager >&2 || true
        tail -n 20 "/var/log/postgresql/postgresql-${ver}-main.log" >&2 2>/dev/null || true
        warn "Restaurando a configuração original do PostgreSQL."
        rm -f "$conf_dir/conf.d/90-openfw.conf"
        cp -a "$conf_dir/pg_hba.conf.dist"   "$conf_dir/pg_hba.conf"
        cp -a "$conf_dir/pg_ident.conf.dist" "$conf_dir/pg_ident.conf"
        systemctl restart "postgresql@${ver}-main" || true
        die "Falha ao reiniciar postgresql@${ver}-main com a configuração do OpenFW (detalhes acima)."
    fi

    # Roles: grupos são criados pela migration; aqui só os logins e o dono.
    pg_exec -d postgres <<'SQL'
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_owner')    THEN CREATE ROLE openfw_owner NOLOGIN;    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_app')      THEN CREATE ROLE openfw_app NOLOGIN;      END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_daemon')   THEN CREATE ROLE openfw_daemon NOLOGIN;   END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_readonly') THEN CREATE ROLE openfw_readonly NOLOGIN; END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_web')      THEN CREATE ROLE openfw_web LOGIN IN ROLE openfw_app;          END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfwd')         THEN CREATE ROLE openfwd LOGIN IN ROLE openfw_daemon;          END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'openfw_metrics')  THEN CREATE ROLE openfw_metrics LOGIN IN ROLE openfw_readonly; END IF;
END
$$;
ALTER ROLE openfw_web     SET search_path = openfw, public;
ALTER ROLE openfwd        SET search_path = openfw, public;
ALTER ROLE openfw_metrics SET search_path = openfw, public;
SQL
    if [[ "$(pg_exec -d postgres -c "SELECT 1 FROM pg_database WHERE datname = '$DB_NAME'")" != "1" ]]; then
        pg_exec -d postgres -c "CREATE DATABASE $DB_NAME OWNER openfw_owner ENCODING 'UTF8' TEMPLATE template0"
    fi
    pg_exec -d postgres -c "REVOKE ALL ON DATABASE $DB_NAME FROM PUBLIC"
    pg_exec -d postgres -c "GRANT CONNECT ON DATABASE $DB_NAME TO openfw_app, openfw_daemon, openfw_readonly"

    if [[ "$MODE" == "ha" && "$HA_NODE" == "secondary" ]]; then
        warn "Nó secondary: o banco será substituído por pg_basebackup do primary no pareamento HA (painel do primary)."
    fi
    OPENFW_VERSION="$OPENFW_REF" bash "$INSTALL_ROOT/current/installer/migrate.sh" "$INSTALL_ROOT/current/migrations"
    ok "PostgreSQL $ver configurado (banco ${DB_NAME}, acesso local via peer auth)"
}

# Grava no banco a topologia escolhida no assistente (idempotente).
seed_database() {
    step "Registrando interfaces e administrador inicial"
    [[ "$(pg_exec -d "$DB_NAME" -c 'SELECT pg_is_in_recovery()')" == "f" ]] || return 0

    local role ifname zone sql=""
    for role in wan lan ha_sync mgmt dmz; do
        case "$role" in
            wan) ifname="$WAN_IF"; zone="WAN" ;;   lan) ifname="$LAN_IF"; zone="LAN" ;;
            ha_sync) ifname="$HA_IF"; zone="HA" ;; mgmt) ifname="$MGMT_IF"; zone="MGMT" ;;
            dmz) ifname="$DMZ_IF"; zone="DMZ" ;;
        esac
        [[ -n "$ifname" ]] || continue
        sql+="INSERT INTO openfw.network_interface (name, kind, role, mac_address)
              VALUES ('$ifname', 'physical', '$role', '${NIC_MAC[$ifname]}')
              ON CONFLICT (name) DO UPDATE SET role = EXCLUDED.role, mac_address = EXCLUDED.mac_address;
              INSERT INTO openfw.zone_interface (zone_id, interface_id)
              SELECT z.id, i.id FROM openfw.zone z, openfw.network_interface i
               WHERE z.name = '$zone' AND i.name = '$ifname'
              ON CONFLICT (interface_id) DO NOTHING;"
    done
    if [[ "$MODE" == "ha" ]]; then
        sql+="UPDATE openfw.ha_cluster SET enabled = true,
                  sync_interface_id = (SELECT id FROM openfw.network_interface WHERE name = '$HA_IF'),
                  sync_network = network('$HA_SYNC_IP'::inet) WHERE id = 1;"
    fi
    pg_exec -d "$DB_NAME" <<SQL
BEGIN;
SET LOCAL openfw.actor_username = 'installer';
$sql
COMMIT;
SQL

    # Administrador inicial: senha aleatória exibida uma única vez.
    if [[ "$(pg_exec -d "$DB_NAME" -c "SELECT count(*) FROM openfw.app_user WHERE role = 'admin'")" == "0" ]]; then
        ADMIN_PASSWORD="$(python3 -I -c 'import secrets; print(secrets.token_urlsafe(15))')"
        local hash
        hash="$(ADMIN_PASSWORD="$ADMIN_PASSWORD" python3 -I -c \
            'import os, argon2; print(argon2.PasswordHasher().hash(os.environ["ADMIN_PASSWORD"]))')"
        pg_exec -d "$DB_NAME" -v hash="$hash" <<'SQL'
BEGIN;
SET LOCAL openfw.actor_username = 'installer';
INSERT INTO openfw.app_user (username, display_name, source, password_hash, role)
VALUES ('admin', 'Administrador', 'local', :'hash', 'admin');
COMMIT;
SQL
    fi
    ok "Topologia registrada no banco"
}

# ----------------------------------------------------------------------------
# 7. Interface HA/SYNC (única interface que o instalador configura)
# ----------------------------------------------------------------------------
setup_ha_sync_interface() {
    [[ "$MODE" == "ha" ]] || return 0
    step "Configurando a interface HA/SYNC (${HA_IF})"
    local f="/etc/network/interfaces.d/openfw-ha-sync"
    cat >"$f" <<EOF
# OpenFW - link dedicado de sincronismo do cluster (gerado pelo install.sh)
auto $HA_IF
iface $HA_IF inet static
    address $HA_SYNC_IP
    mtu 1500
EOF
    fix_perms 0644 root:root "$f"
    grep -qE '^\s*source(-directory)?\s+/etc/network/interfaces\.d' /etc/network/interfaces 2>/dev/null \
        || echo 'source /etc/network/interfaces.d/*' >>/etc/network/interfaces
    if ! ip -4 -o addr show dev "$HA_IF" | grep -q " ${HA_SYNC_IP%/*}/"; then
        ip link set "$HA_IF" up
        ip addr add "$HA_SYNC_IP" dev "$HA_IF" 2>/dev/null || true
    fi
    if ping -c 2 -W 1 -I "$HA_IF" "$HA_PEER_IP" >/dev/null 2>&1; then
        ok "Par ${HA_PEER_IP} responde pela HA/SYNC"
    else
        warn "Par ${HA_PEER_IP} ainda não responde (normal se o outro nó não foi instalado)."
    fi
}

# ----------------------------------------------------------------------------
# 8. Kernel (sysctl)
# ----------------------------------------------------------------------------
setup_sysctl() {
    step "Ajustando parâmetros do kernel"
    cat >/etc/sysctl.d/90-openfw.conf <<'EOF'
# OpenFW (gerado pelo install.sh)
net.ipv4.ip_forward = 1
net.ipv6.conf.all.forwarding = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.netfilter.nf_conntrack_max = 262144
# keepalived: permite bind em VIP que ainda não está neste nó
net.ipv4.ip_nonlocal_bind = 1
EOF
    fix_perms 0644 root:root /etc/sysctl.d/90-openfw.conf
    modprobe nf_conntrack 2>/dev/null || true
    echo nf_conntrack >/etc/modules-load.d/openfw.conf
    fix_perms 0644 root:root /etc/modules-load.d/openfw.conf
    sysctl -q --system
    ok "sysctl aplicado"
}

# ----------------------------------------------------------------------------
# 9. Certificado inicial + Apache2
# ----------------------------------------------------------------------------
setup_tls() {
    step "Gerando certificado autoassinado inicial do painel"
    local crt="$ETC_DIR/tls/openfw.crt" key="$ETC_DIR/tls/openfw.key"
    if [[ -s "$crt" && -s "$key" ]]; then ok "Certificado já existe; mantido"; return; fi
    local fqdn san ip
    fqdn="$(hostname -f 2>/dev/null || hostname)"
    san="DNS:${fqdn},DNS:$(hostname -s)"
    for ip in ${NIC_ADDR[$LAN_IF]//,/ } ${MGMT_IF:+${NIC_ADDR[$MGMT_IF]//,/ }}; do san+=",IP:${ip%/*}"; done
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 825 \
        -subj "/CN=${fqdn}/O=OpenFW" -addext "subjectAltName=${san}" \
        -addext "extendedKeyUsage=serverAuth" -keyout "$key" -out "$crt" 2>/dev/null
    chown root:ssl-cert "$crt" "$key"; chmod 0644 "$crt"; chmod 0640 "$key"
    # Será importado para a tabela certificate (purpose = web_ui) pelo openfwd no primeiro boot.
    ok "Certificado autoassinado: $crt (troque por ACME/custom no painel)"
}

setup_apache() {
    step "Configurando Apache2 (HTTPS obrigatório + proxy reverso)"
    usermod -aG ssl-cert www-data
    a2enmod -q ssl headers proxy proxy_http proxy_wstunnel rewrite >/dev/null
    a2dismod -q -f status autoindex >/dev/null 2>&1 || true
    a2dissite -q 000-default default-ssl >/dev/null 2>&1 || true
    a2disconf -q serve-cgi-bin >/dev/null 2>&1 || true

    local fqdn; fqdn="$(hostname -f 2>/dev/null || hostname)"
    sed -e "s|@@FQDN@@|${fqdn}|g" \
        -e "s|@@LISTEN_ADDR@@|*|g" \
        -e "s|@@CERT_FILE@@|$ETC_DIR/tls/openfw.crt|g" \
        -e "s|@@KEY_FILE@@|$ETC_DIR/tls/openfw.key|g" \
        -e "s|@@BACKEND@@|$BACKEND_ADDR|g" \
        "$INSTALL_ROOT/current/templates/apache/openfw.conf" >/etc/apache2/sites-available/openfw.conf.new
    fix_perms 0644 root:root /etc/apache2/sites-available/openfw.conf.new

    mv /etc/apache2/sites-available/openfw.conf /etc/apache2/sites-available/openfw.conf.bak 2>/dev/null || true
    mv /etc/apache2/sites-available/openfw.conf.new /etc/apache2/sites-available/openfw.conf
    a2ensite -q openfw >/dev/null
    if ! apachectl configtest >/dev/null 2>&1; then
        apachectl configtest || true
        [[ -f /etc/apache2/sites-available/openfw.conf.bak ]] && \
            mv /etc/apache2/sites-available/openfw.conf.bak /etc/apache2/sites-available/openfw.conf
        die "Configuração do Apache inválida; a versão anterior foi restaurada."
    fi
    rm -f /etc/apache2/sites-available/openfw.conf.bak
    systemctl enable apache2 >/dev/null
    systemctl reload-or-restart apache2
    ok "Apache2 servindo HTTPS em :443 (HTTP :80 redireciona)"
}

# ----------------------------------------------------------------------------
# 10. Política base de firewall (anti-lockout) até o openfwd assumir
# ----------------------------------------------------------------------------
setup_bootstrap_firewall() {
    [[ "${OPENFW_SKIP_FIREWALL:-0}" == "1" ]] && { warn "OPENFW_SKIP_FIREWALL=1: política base não aplicada."; return; }
    step "Aplicando política base de firewall (anti-lockout)"
    local f=/var/lib/openfw/snapshots/bootstrap.v4 admin_if
    {
        echo "# OpenFW bootstrap - gerado em $(date -Is)"
        echo "*filter"
        echo ":INPUT DROP [0:0]"
        echo ":FORWARD DROP [0:0]"
        echo ":OUTPUT ACCEPT [0:0]"
        echo "-A INPUT -i lo -j ACCEPT"
        echo "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        echo "-A INPUT -p icmp --icmp-type echo-request -m limit --limit 10/second -j ACCEPT"
        for admin_if in "$LAN_IF" ${MGMT_IF:+"$MGMT_IF"}; do
            echo "-A INPUT -i $admin_if -p tcp -m multiport --dports 22,80,443 -m comment --comment openfw-anti-lockout -j ACCEPT"
        done
        # Sessões SSH ativas do instalador: liberadas antes do DROP de INVALID, porque uma
        # conexão aberta antes do conntrack carregar pode não ser vista como ESTABLISHED.
        local ip p
        for ip in "${SSH_CLIENT_IPS[@]}"; do
            for p in ${SSH_PORTS:-22}; do
                echo "-A INPUT -s $ip/32 -p tcp --dport $p -m comment --comment openfw-installer-ssh -j ACCEPT"
            done
            # Mesma origem acessa o painel, mesmo que chegue pela WAN (comum em laboratório).
            echo "-A INPUT -s $ip/32 -p tcp --dport 443 -m comment --comment openfw-installer-admin -j ACCEPT"
        done
        echo "-A INPUT -m conntrack --ctstate INVALID -j DROP"
        if [[ "$MODE" == "ha" ]]; then
            echo "-A INPUT -i $HA_IF -s $HA_PEER_IP/32 -m comment --comment openfw-ha-sync -j ACCEPT"
            echo "-A INPUT -i $WAN_IF -p vrrp -j ACCEPT"
            echo "-A INPUT -i $LAN_IF -p vrrp -j ACCEPT"
        fi
        echo "-A INPUT -i $WAN_IF -m limit --limit 5/min -j NFLOG --nflog-group 10 --nflog-prefix OFW-DROP-WAN"
        echo "-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
        echo "-A FORWARD -i $LAN_IF -o $WAN_IF -j ACCEPT"
        echo "COMMIT"
        echo "*nat"
        echo ":PREROUTING ACCEPT [0:0]"
        echo ":INPUT ACCEPT [0:0]"
        echo ":OUTPUT ACCEPT [0:0]"
        echo ":POSTROUTING ACCEPT [0:0]"
        echo "-A POSTROUTING -o $WAN_IF -j MASQUERADE"
        echo "COMMIT"
    } >"$f"

    local snap=/var/lib/openfw/snapshots/pre-install.v4 open=/var/lib/openfw/snapshots/rollback-open.v4
    [[ -s "$snap" ]] || iptables-save >"$snap"   # guarda só o estado original da primeira execução
    printf '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n' >"$open"
    iptables-restore --test <"$f" || die "Política base inválida (iptables-restore --test falhou). Nada foi alterado."

    # Dead Man's Switch do próprio instalador: se a sessão cair e ninguém confirmar,
    # o systemd abre o firewall de novo em 120 s.
    systemctl stop openfw-bootstrap-rollback.timer >/dev/null 2>&1 || true
    systemctl reset-failed openfw-bootstrap-rollback.service >/dev/null 2>&1 || true
    systemd-run --quiet --unit=openfw-bootstrap-rollback --on-active=120 \
        /usr/sbin/iptables-restore "$open"
    iptables-restore <"$f"

    if [[ "$UNATTENDED" == "1" ]]; then
        systemctl stop openfw-bootstrap-rollback.timer >/dev/null 2>&1 || true
        ok "Política base aplicada"
        return
    fi
    local ans=""
    echo "  Política base aplicada. Se você está lendo isto, sua sessão sobreviveu."
    read -r -t 60 -p "  Confirme digitando 's' em até 60 s (sem resposta = reverter em 120 s): " ans </dev/tty || true
    echo
    if [[ "${ans,,}" =~ ^(s|sim|y|yes)$ ]]; then
        systemctl stop openfw-bootstrap-rollback.timer >/dev/null 2>&1 || true
        ok "Política base confirmada; snapshot original em $snap"
    else
        iptables-restore "$open"
        systemctl stop openfw-bootstrap-rollback.timer >/dev/null 2>&1 || true
        warn "Sem confirmação: firewall revertido para ACCEPT. Rode o instalador de novo pela LAN ou pelo console."
    fi
}

# ----------------------------------------------------------------------------
# 11. Serviços systemd
# ----------------------------------------------------------------------------
setup_services() {
    step "Instalando serviços systemd"
    local tpl="$INSTALL_ROOT/current/templates/systemd"
    install -m 0644 "$tpl/openfwd.service"    /etc/systemd/system/openfwd.service
    install -m 0644 "$tpl/openfw-web.service" /etc/systemd/system/openfw-web.service
    systemctl daemon-reload
    systemctl enable openfwd openfw-web >/dev/null

    # Fase 1: daemon e backend ainda são esqueletos. Só inicia se o código existir.
    if [[ -f "$INSTALL_ROOT/current/daemon/openfwd/__main__.py" ]]; then
        systemctl restart openfwd
    else
        warn "openfwd ainda não implementado nesta versão; serviço habilitado mas não iniciado."
    fi
    if [[ -f "$INSTALL_ROOT/current/web/openfw_web/main.py" ]]; then
        systemctl restart openfw-web
    else
        warn "openfw-web ainda não implementado nesta versão; serviço habilitado mas não iniciado."
    fi
}

finish() {
    local url_ip="${NIC_ADDR[$LAN_IF]:-}"
    if [[ -n "$MGMT_IF" && -n "${NIC_ADDR[$MGMT_IF]:-}" ]]; then url_ip="${NIC_ADDR[$MGMT_IF]}"; fi
    url_ip="${url_ip%%,*}"; url_ip="${url_ip%/*}"
    step "Instalação concluída"
    echo "  Painel:   https://${url_ip:-<IP-da-LAN>}/"
    if [[ -n "${ADMIN_PASSWORD:-}" ]]; then
        echo "  Usuário:  admin"
        echo "  Senha:    ${C_BLD}${ADMIN_PASSWORD}${C_RST}   (exibida somente agora; ative o 2FA no primeiro login)"
    fi
    [[ "$MODE" == "ha" && "$HA_NODE" == "primary" ]] && \
        echo "  HA:       instale o nó secondary e conclua o pareamento em Sistema > Alta Disponibilidade."
    [[ "$MODE" == "ha" && "$HA_NODE" == "secondary" ]] && \
        echo "  HA:       conclua o pareamento pelo painel do nó primary."
    echo "  Log:      $LOG_FILE"
}

main() {
    install -d -m 0750 "$LOG_DIR" 2>/dev/null || true
    exec > >(tee -a "$LOG_FILE") 2>&1
    printf '%sOpenFW installer%s - %s\n' "$C_BLD" "$C_RST" "$(date -Is)"

    preflight
    acquire_lock
    load_previous_answers
    resolve_ref
    detect_nics
    network_wizard
    show_summary
    install_packages
    setup_users_and_dirs
    fetch_code
    setup_secrets
    write_config
    setup_postgres
    seed_database
    setup_ha_sync_interface
    setup_sysctl
    setup_tls
    setup_apache
    setup_bootstrap_firewall
    setup_services
    finish
}

main "$@"
