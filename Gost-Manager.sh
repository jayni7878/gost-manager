#!/usr/bin/env bash
# ==============================================================================
#  Gost-Tunnel-Manager  ->  Performance / Stability Edition
#  ---------------------------------------------------------------------------
#  Optimized fork of: https://github.com/behzadea12/Gost-Tunnel-Manager
#  Version: 2.0.0-perf
#
#  What changed vs 1.3.0 (short list):
#    * Real KCP tunables (gost v2 only reads KCP options from a JSON file,
#      so every "mode=fast3&mtu=..." style URL parameter in v1.3.0 was
#      silently ignored). Now a tuned config file is generated per tunnel.
#    * Relay "nodelay", dial "timeout", ws rbuf/wbuf, mux "ping",
#      quic keepalive -> lower latency and fewer stalls.
#    * IPv4 + IPv6 + domain support on both sides (bracketed IPv6,
#      dual-stack listeners, SAN in certificates, ip6tables/ufw rules).
#    * Multi-address failover (ip=...&strategy=round&max_fails=..&fail_timeout=..)
#      so one tunnel can use several IPs / IPv6 / domain endpoints.
#    * Host network tuning (BBR + fq + big socket buffers) for high
#      throughput on lossy Iran<->Kharej paths.
#    * Watchdog rewritten: systemd timer, no needless restarts, back-off,
#      restart-rate limiting (the v1 cron watchdog restarted tunnels on
#      every transient loss, which killed throughput).
#    * Correct protocol-layer authentication (user:pass / ss cipher) instead
#      of the ignored "?key=" parameter; KCP crypt key still via key=.
#    * gRPC profiles removed (gost v2 has no gRPC transport at all) and
#      replaced by working relay+tls / h2 / h2c / otls / ftcp profiles.
#    * obfs4 now usable: state-dir is persistent and the server prints the
#      generated obfs4 cert in a client-importable form.
#    * One-paste server -> client config token (no more protocol mismatch).
#    * Certificates with proper SAN (DNS + IPv4 + IPv6), per-tunnel certs,
#      optional Let's Encrypt reuse.
#    * Lots of small bug fixes (undefined $server_ip, duplicated functions,
#      broken watchdog HTTP probe, unquoted ExecStart, IPv4-only validation).
#
#  Requires: root, bash >= 4.2, systemd, curl/wget, openssl, gost v2.12.0
# ==============================================================================

set -o pipefail

readonly SCRIPT_VERSION="2.0.0-perf"
readonly MANAGER_NAME="gost-manager"
readonly MANAGER_PATH="/usr/local/bin/${MANAGER_NAME}"

readonly CONFIG_DIR="/etc/gost"
readonly STATE_DIR="${CONFIG_DIR}/tunnels"      # per-tunnel metadata (0600)
readonly KCP_DIR="${CONFIG_DIR}/kcp"            # per-tunnel KCP json configs
readonly TLS_DIR="${CONFIG_DIR}/tls"            # certificates
readonly OBFS_DIR="${CONFIG_DIR}/obfs4"         # obfs4 persistent state
readonly BACKUP_DIR="/root/gost-backups"
readonly LOG_DIR="/var/log/gost"
readonly UNIT_DIR="/etc/systemd/system"
readonly BIN_PATH="/usr/local/bin/gost"
readonly WATCHDOG_PATH="/usr/local/bin/gost-watchdog"
readonly WATCHDOG_UNIT="gost-watchdog.service"
readonly WATCHDOG_TIMER="gost-watchdog.timer"
readonly SYSCTL_FILE="/etc/sysctl.d/99-gost-tunnel.conf"
readonly MODULES_FILE="/etc/modules-load.d/gost-tunnel.conf"
readonly LIMITS_FILE="/etc/security/limits.d/99-gost.conf"
readonly MANAGER_LOG="${LOG_DIR}/manager.log"
readonly WATCHDOG_LOG="${LOG_DIR}/watchdog.log"

readonly GOST_VERSION="2.12.0"

# Raw URL this script can re-download itself from. Needed because with
# "bash <(curl ...)" or "curl ... | bash" the script is not a regular file and
# cannot simply be copied to /usr/local/bin. Override with:
#   GOST_MANAGER_SELF_URL=https://... bash Gost-Manager.sh
SELF_URL="${GOST_MANAGER_SELF_URL:-https://raw.githubusercontent.com/jayni7878/gost-manager/main/Gost-Manager.sh}"

# Password alphabet: everything accepted by URL userinfo and by the config
# token, so no percent-encoding is needed anywhere (keeps systemd happy).
readonly PASS_CHARS='A-Za-z0-9._~!*+=-'

# ------------------------------------------------------------------------------
# Colors / output helpers
# ------------------------------------------------------------------------------
readonly RED='\033[0;31m'
readonly GREEN='\033[0;32m'
readonly YELLOW='\033[1;33m'
readonly BLUE='\033[0;34m'
readonly MAGENTA='\033[0;35m'
readonly CYAN='\033[0;36m'
readonly WHITE='\033[1;37m'
readonly ORANGE='\033[0;33m'
readonly PURPLE='\033[0;35m'
readonly BOLD='\033[1m'
readonly DIM='\033[2m'
readonly NC='\033[0m'

print_step()    { echo -e "${BLUE}[•]${NC} $*"; }
print_success() { echo -e "${GREEN}[✓]${NC} $*"; }
print_error()   { echo -e "${RED}[✗]${NC} $*" >&2; }
print_warning() { echo -e "${YELLOW}[!]${NC} $*"; }
print_info()    { echo -e "${CYAN}[i]${NC} $*"; }
print_ok()      { echo -e "  ${GREEN}✓${NC} $*"; }

log_msg() {
    mkdir -p "$LOG_DIR" 2>/dev/null
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$MANAGER_LOG" 2>/dev/null
    local sz
    sz=$(wc -c <"$MANAGER_LOG" 2>/dev/null || echo 0)
    if [ "$sz" -gt 524288 ]; then
        tail -n 2000 "$MANAGER_LOG" >"${MANAGER_LOG}.tmp" 2>/dev/null && mv "${MANAGER_LOG}.tmp" "$MANAGER_LOG"
    fi
}

die() { print_error "$*"; exit 1; }

pause() {
    echo ""
    if [ -t 0 ]; then
        read -r -p "$(echo -e "${YELLOW}Press Enter to continue...${NC}")" _
    else
        read -r -p "$(echo -e "${YELLOW}Press Enter to continue...${NC}")" _ </dev/tty
    fi
}

# read one line, preferring /dev/tty so that "bash <(curl ...)" works
read_line() {
    local __outvar="$1" __value=""
    if [ -t 0 ]; then
        IFS= read -r __value || __value=""
    else
        IFS= read -r __value </dev/tty || __value=""
    fi
    printf -v "$__outvar" '%s' "$__value"
}

# ask "Prompt" [default]  -> ANSWER
ask() {
    local prompt="$1" default="${2:-}"
    local shown="$prompt"
    [ -n "$default" ] && shown="$prompt [${default}]"
    echo -ne "${YELLOW}[•]${NC} ${shown}: "
    local __v=""
    read_line __v
    ANSWER="${__v:-$default}"
}

# ask_required "Prompt" [default] -> ANSWER (never empty)
ask_required() {
    while true; do
        ask "$1" "${2:-}"
        [ -n "$ANSWER" ] && return 0
        print_warning "Value required."
    done
}

ask_yn() { # ask_yn "Question" [y|n] -> 0 for yes
    local prompt="$1" default="${2:-n}" __v=""
    local hint="y/N"; [ "$default" = "y" ] && hint="Y/n"
    echo -ne "${YELLOW}[•]${NC} ${prompt} (${hint}): "
    read_line __v
    __v="${__v:-$default}"
    [[ "$__v" =~ ^[Yy]$ ]]
}

ask_choice() { # ask_choice "Prompt" "valid list" default
    local prompt="$1" valid="$2" default="${3:-}"
    local __v=""
    while true; do
        ask "$prompt" "$default"
        __v="$ANSWER"
        for v in $valid; do
            [ "$__v" = "$v" ] && { ANSWER="$__v"; return 0; }
        done
        print_warning "Invalid choice: '$__v' (valid: $valid)"
    done
}

hr() { echo -e "${BLUE}════════════════════════════════════════════════════════════${NC}"; }
title() {
    echo ""
    hr
    echo -e "${WHITE}  $*${NC}"
    hr
}

# ------------------------------------------------------------------------------
# Validation helpers
# ------------------------------------------------------------------------------
is_ipv4() {
    local ip="$1" o
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    IFS='.' read -ra o <<<"$ip"
    [ "${#o[@]}" -eq 4 ] || return 1
    for part in "${o[@]}"; do
        [ "$part" -le 255 ] 2>/dev/null || return 1
    done
    return 0
}

is_ipv6() {
    local ip="$1"
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ ]] || return 1
    # at most one "::"
    local dc="${ip//[^:]/}"
    [ "${#dc}" -le 7 ] || return 1
    [[ "$ip" =~ ::: ]] && return 1
    [[ "$ip" =~ ^: ]] && [[ ! "$ip" =~ ^:: ]] && return 1
    [[ "$ip" =~ :$ ]] && [[ ! "$ip" =~ ::$ ]] && return 1
    return 0
}

is_domain() {
    local d="$1" tld
    [ "${#d}" -le 253 ] || return 1
    case "$d" in *.*) ;; *) return 1 ;; esac
    [[ "$d" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$ ]] || return 1
    tld="${d##*.}"
    # a pure numeric TLD is not a domain (it is a broken IPv4 like 1.2.3)
    [[ "$tld" =~ [A-Za-z] ]] || return 1
    return 0
}

strip_brackets() { local h="$1"; h="${h#[}"; h="${h%]}"; echo "$h"; }

# host -> address usable inside a gost URL (IPv6 must be bracketed)
url_host() {
    local h
    h=$(strip_brackets "$1")
    if is_ipv6 "$h"; then
        echo "[$h]"
    else
        echo "$h"
    fi
}

# host[:port] for the "ip=" list of a node: IPv6 must be [addr]:port
ip_list_entry() {
    local h port="$2"
    h=$(strip_brackets "$1")
    if is_ipv6 "$h"; then
        echo "[$h]:${port}"
    else
        echo "${h}:${port}"
    fi
}

# accepts: IPv4, IPv6 (bare or [bracketed]), FQDN
validate_host() {
    local h
    h=$(strip_brackets "$1")
    [ -n "$h" ] || return 1
    is_ipv4 "$h" && return 0
    is_ipv6 "$h" && return 0
    is_domain "$h" && return 0
    return 1
}

# comma separated list of hosts -> 0 if all valid
validate_host_list() {
    local list="$1" item
    IFS=',' read -ra __items <<<"$list"
    [ "${#__items[@]}" -gt 0 ] || return 1
    for item in "${__items[@]}"; do
        item="$(echo "$item" | tr -d ' ')"
        [ -z "$item" ] && continue
        validate_host "$item" || return 1
    done
    return 0
}

validate_port() {
    local p="$1"
    [[ "$p" =~ ^[0-9]+$ ]] || return 1
    [ "$p" -ge 1 ] && [ "$p" -le 65535 ]
}

clean_port_list() {
    local ports in port cleaned=""
    ports=$(echo "$1" | tr -d ' ')
    IFS=',' read -ra in <<<"$ports"
    for port in "${in[@]}"; do
        [ -z "$port" ] && continue
        if validate_port "$port"; then
            case ",$cleaned," in
                *",$port,"*) ;;                 # de-duplicate
                *) cleaned="${cleaned:+$cleaned,}$port" ;;
            esac
        else
            print_warning "Invalid port '$port' ignored" >&2
        fi
    done
    echo "$cleaned"
}

validate_password() {
    local p="$1"
    [ -n "$p" ] || return 1
    [[ "$p" =~ ^[A-Za-z0-9._~!*+=-]{4,128}$ ]]
}

generate_password() { openssl rand -hex 16 2>/dev/null || head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n'; }

# Ask for a password with validation loop. Sets ANSWER.
ask_password() {
    local prompt="$1" default="${2:-}" __v=""
    while true; do
        ask "$prompt" "$default"
        __v="$ANSWER"
        if validate_password "$__v"; then ANSWER="$__v"; return 0; fi
        print_warning "Use 4-128 chars from: A-Z a-z 0-9 . _ ~ ! * + = -"
    done
}

# ------------------------------------------------------------------------------
# System detection
# ------------------------------------------------------------------------------
check_root() { [ "$EUID" -eq 0 ] || die "This script must be run as root."; }

detect_arch() {
    case "$(uname -m)" in
        x86_64|amd64)  echo "amd64" ;;
        aarch64|arm64) echo "arm64" ;;
        armv7l)        echo "armv7" ;;
        armv6l)        echo "armv6" ;;
        i386|i686)     echo "386" ;;
        *)             echo "amd64" ;;
    esac
}

has_systemd() { command -v systemctl >/dev/null 2>&1; }

ipv6_available() {
    [ -f /proc/net/if_inet6 ] || return 1
    local d
    d=$(sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo 0)
    [ "$d" = "1" ] && return 1
    return 0
}

# detect_public_ip 4|6  -> prints address or empty
detect_public_ip() {
    local fam="$1" svc ip
    local -a v4_services=("https://api.ipify.org" "https://ifconfig.me/ip" "https://icanhazip.com" "https://checkip.amazonaws.com" "https://ipinfo.io/ip")
    local -a v6_services=("https://api6.ipify.org" "https://6.ident.me" "https://icanhazip.com" "https://ifconfig.co/ip")

    if [ "$fam" = "4" ]; then
        for svc in "${v4_services[@]}"; do
            ip=$(curl -4 -fsS --max-time 4 --connect-timeout 3 "$svc" 2>/dev/null | tr -d '[:space:]')
            is_ipv4 "$ip" && { echo "$ip"; return 0; }
        done
        # fallback: default-route source address
        ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
        is_ipv4 "$ip" && { echo "$ip"; return 0; }
    else
        ipv6_available || return 0
        for svc in "${v6_services[@]}"; do
            ip=$(curl -6 -fsS --max-time 4 --connect-timeout 3 "$svc" 2>/dev/null | tr -d '[:space:]')
            is_ipv6 "$ip" && { echo "$ip"; return 0; }
        done
        # fallback: first global-scope address
        ip=$(ip -6 addr show scope global 2>/dev/null | awk '/inet6/ {print $2}' | cut -d/ -f1 | head -1)
        is_ipv6 "$ip" && { echo "$ip"; return 0; }
    fi
    return 0
}

# ------------------------------------------------------------------------------
# Small generic helpers
# ------------------------------------------------------------------------------
q_append() { # q_append "<current query>" "<kv>"  -> prints joined query
    local cur="$1" kv="$2"
    [ -z "$kv" ] && { echo "$cur"; return; }
    if [ -z "$cur" ]; then echo "$kv"; else echo "${cur}&${kv}"; fi
}

sanitize_service_name() {
    echo "$1" | tr -cd '[:alnum:]-' | sed 's/--*/-/g' | sed 's/^-//;s/-$//'
}

# systemd-safe quoting for ExecStart arguments (double quotes + %% for %)
systemd_quote() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//%/%%}"
    printf '"%s"' "$s"
}

unit_exists() { [ -f "${UNIT_DIR}/$1.service" ]; }

service_active() { systemctl is-active --quiet "$1" 2>/dev/null; }
service_enabled() { systemctl is-enabled --quiet "$1" 2>/dev/null; }

list_tunnel_units() {
    systemctl list-unit-files --type=service --no-pager --no-legend 2>/dev/null \
        | awk '{print $1}' | grep -E '^gost-(server|client)-' | sort -u
}

wait_for_port() { # wait_for_port <port> [tries]
    local port="$1" tries="${2:-20}" i
    for ((i = 0; i < tries; i++)); do
        if ss -ltn 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"; then
            return 0
        fi
        if ss -lun 2>/dev/null | awk '{print $4}' | grep -qE "[:.]${port}$"; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

# ==============================================================================
#  ENVIRONMENT / PACKAGES
# ==============================================================================
setup_environment() {
    print_step "Preparing environment..."
    mkdir -p "$CONFIG_DIR" "$STATE_DIR" "$KCP_DIR" "$TLS_DIR" "$OBFS_DIR" "$LOG_DIR" "$BACKUP_DIR"
    chmod 700 "$STATE_DIR" 2>/dev/null
    chmod 700 "$TLS_DIR" 2>/dev/null

    local -a need=()
    command -v curl    >/dev/null || need+=("curl")
    command -v wget    >/dev/null || need+=("wget")
    command -v openssl >/dev/null || need+=("openssl")
    command -v ss      >/dev/null || need+=("iproute2")
    command -v nano    >/dev/null || need+=("nano")
    command -v journalctl >/dev/null || need+=("systemd")

    if [ "${#need[@]}" -gt 0 ]; then
        if command -v apt-get >/dev/null; then
            apt-get update -qq >/dev/null 2>&1
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}" >/dev/null 2>&1
        elif command -v dnf >/dev/null; then
            dnf install -y -q "${need[@]}" >/dev/null 2>&1
        elif command -v yum >/dev/null; then
            yum install -y -q "${need[@]}" >/dev/null 2>&1
        elif command -v apk >/dev/null; then
            apk add --no-cache "${need[@]}" >/dev/null 2>&1
        fi
    fi
    print_success "Environment ready"
}

# ==============================================================================
#  NETWORK / KERNEL TUNING  (the biggest single win for throughput & stability)
# ==============================================================================
network_tuning_status() {
    local cc qdisc
    cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "?")
    qdisc=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo "?")
    local rmem
    rmem=$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)
    echo "${cc}|${qdisc}|${rmem}"
}

apply_network_tuning() {
    print_step "Applying kernel/network tuning (BBR + fq + large socket buffers)..."

    if ! sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        modprobe tcp_bbr 2>/dev/null || true
        mkdir -p "$(dirname "$MODULES_FILE")"
        grep -qs '^tcp_bbr$' "$MODULES_FILE" 2>/dev/null || echo "tcp_bbr" >>"$MODULES_FILE"
    fi

    local cc="bbr"
    if ! sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null | grep -qw bbr; then
        print_warning "Kernel has no BBR (needs >= 4.9). Falling back to the current CC."
        cc=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo "")
        case "$cc" in ""|"?"|"bbr") cc="cubic" ;; esac
    fi

    cat >"$SYSCTL_FILE" <<EOF
# Generated by gost-manager $SCRIPT_VERSION - safe to delete
# --- congestion control: BBR handles lossy/high-RTT Iran<->Kharej paths far
# --- better than cubic; fq keeps pacing + latency low.
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = $cc

# --- socket buffers (KCP/QUIC need big UDP buffers, wss/tls need big TCP)
net.core.rmem_max = 33554432
net.core.wmem_max = 33554432
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.tcp_rmem = 4096 87380 33554432
net.ipv4.tcp_wmem = 4096 65536 33554432
net.ipv4.udp_rmem_min = 16384
net.ipv4.udp_wmem_min = 16384
net.ipv6.neigh.default.gc_thresh1 = 1024
net.ipv6.neigh.default.gc_thresh2 = 4096
net.ipv6.neigh.default.gc_thresh3 = 8192

# --- connection handling / burst absorption
net.core.somaxconn = 65535
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_max_syn_backlog = 16384
net.ipv4.ip_local_port_range = 10240 65000

# --- latency & recovery
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
net.ipv4.tcp_fastopen = 3
net.ipv4.tcp_notsent_lowat = 16384
net.ipv4.tcp_fin_timeout = 15
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_keepalive_time = 120
net.ipv4.tcp_keepalive_intvl = 20
net.ipv4.tcp_keepalive_probes = 5

# --- file handles
fs.file-max = 2097152
EOF

    sysctl -q -p "$SYSCTL_FILE" 2>/dev/null || sysctl --system >/dev/null 2>&1

    # persistent file-descriptor limits for interactive shells too
    cat >"$LIMITS_FILE" <<EOF
* soft nofile 1048576
* hard nofile 1048576
root soft nofile 1048576
root hard nofile 1048576
EOF

    local st
    st=$(network_tuning_status)
    print_success "Tuning applied -> CC:${st%%|*}, qdisc:$(echo "$st" | cut -d'|' -f2), rmem_max:$(echo "$st" | cut -d'|' -f3)"
    log_msg "network tuning applied (cc/$(echo "$st" | cut -d'|' -f1))"
}

remove_network_tuning() {
    print_warning "Removing $SYSCTL_FILE and restoring stock CC/qdisc..."
    rm -f "$SYSCTL_FILE" "$LIMITS_FILE"
    sysctl -q -w net.core.default_qdisc=fq_codel >/dev/null 2>&1
    sysctl -q -w net.ipv4.tcp_congestion_control=cubic >/dev/null 2>&1
    sysctl --system >/dev/null 2>&1
    print_success "Reverted (reboot recommended)"
}

show_network_tuning() {
    local st cc qdisc rmem
    st=$(network_tuning_status)
    cc="${st%%|*}"; qdisc=$(echo "$st" | cut -d'|' -f2); rmem=$(echo "$st" | cut -d'|' -f3)
    title "Network tuning status"
    echo -e "${WHITE}Congestion control:${NC} $cc $( [ "$cc" = "bbr" ] && echo -e "${GREEN}(optimal)${NC}" || echo -e "${YELLOW}(not bbr)${NC}")"
    echo -e "${WHITE}Queue discipline:${NC}   $qdisc"
    echo -e "${WHITE}rmem_max:${NC}           $rmem"
    echo -e "${WHITE}wmem_max:${NC}           $(sysctl -n net.core.wmem_max 2>/dev/null)"
    echo -e "${WHITE}file-max:${NC}           $(sysctl -n fs.file-max 2>/dev/null)"
    echo -e "${WHITE}IPv6 enabled:${NC}       $(ipv6_available && echo yes || echo no)"
    echo -e "${WHITE}Config file:${NC}        $( [ -f "$SYSCTL_FILE" ] && echo "$SYSCTL_FILE" || echo "not installed")"
    echo ""
    if ask_yn "Apply / refresh the recommended tuning now?" y; then
        apply_network_tuning
    fi
    if [ -f "$SYSCTL_FILE" ] && ask_yn "Remove the tuning file (restore kernel defaults)?" n; then
        remove_network_tuning
    fi
    pause
}

# ==============================================================================
#  CERTIFICATES  (stealth self-signed with SAN / Let's Encrypt / custom)
# ==============================================================================
generate_self_signed_cert() {
    local cn="$1" out_base="$2"
    local crt="${out_base}.crt" key="${out_base}.key"
    [ -f "$crt" ] && [ -f "$key" ] && { echo "$crt|$key"; return 0; }

    local pv4 pv6 san_cnf
    pv4=$(detect_public_ip 4)
    pv6=$(detect_public_ip 6)
    [ -z "$cn" ] && cn="www.speedtest.net"

    mkdir -p "$(dirname "$out_base")"
    local di=0 ii=0
    san_cnf=$(mktemp)
    {
        echo "[req]"
        echo "distinguished_name = dn"
        echo "x509_extensions = v3"
        echo "prompt = no"
        echo "[dn]"
        echo "C = US"
        echo "ST = California"
        echo "L = Los Angeles"
        echo "O = Speedtest Inc"
        echo "CN = $cn"
        echo "[v3]"
        echo "basicConstraints = CA:FALSE"
        echo "keyUsage = digitalSignature, keyEncipherment"
        echo "extendedKeyUsage = serverAuth"
        echo "subjectAltName = @alts"
        echo "[alts]"
        echo "DNS.$((++di)) = $cn"
        if [ "$cn" != "www.speedtest.net" ]; then echo "DNS.$((++di)) = www.speedtest.net"; fi
        echo "DNS.$((++di)) = localhost"
        if is_ipv4 "$cn"; then echo "IP.$((++ii)) = $cn"; fi
        [ -n "$pv4" ] && echo "IP.$((++ii)) = $pv4"
        [ -n "$pv6" ] && echo "IP.$((++ii)) = $pv6"
        echo "IP.$((++ii)) = 127.0.0.1"
    } >"$san_cnf"

    print_step "Generating cipher suite / certificate (SAN: $cn${pv4:+, $pv4}${pv6:+, $pv6})..." >&2
    if ! openssl req -new -newkey rsa:2048 -nodes -x509 -days 3650 \
        -config "$san_cnf" -keyout "$key" -out "$crt" >/dev/null 2>&1; then
        rm -f "$san_cnf"
        print_error "openssl failed to create certificate"
        return 1
    fi
    rm -f "$san_cnf"
    chmod 600 "$key"; chmod 644 "$crt"
    echo "$crt|$key"
}

install_le_renew_hook() {
    local hook_dir="/etc/letsencrypt/renewal-hooks/deploy"
    [ -d /etc/letsencrypt ] || return 0
    mkdir -p "$hook_dir"
    cat >"${hook_dir}/50-gost-restart.sh" <<'EOF'
#!/bin/sh
# Restart gost tunnels after a certificate renewal so the new cert is loaded.
for s in $(systemctl list-units --type=service --all --no-legend --plain 2>/dev/null | awk '{print $1}' | grep -E '^gost-(server|client)-'); do
    systemctl try-restart "$s" >/dev/null 2>&1 || true
done
EOF
    chmod +x "${hook_dir}/50-gost-restart.sh"
    print_success "Let's Encrypt deploy hook installed (auto-restart on renew)"
}

# Cert modes menu. Sets CERT_MODE and (for self/custom) CERT_FILE/KEY_FILE.
select_certificate_mode() {
    local need_domain="${1:-no}"
    title "TLS certificate"
    echo -e "${WHITE}[1]${NC} Stealth self-signed  (recommended for tunnels, works with any IP/domain)"
    echo -e "${WHITE}[2]${NC} Let's Encrypt / acme.sh certificate for a real domain"
    echo -e "${WHITE}[3]${NC} Custom certificate files"
    echo ""
    ask_choice "Select" "1 2 3" "1"
    case "$ANSWER" in
        2) CERT_MODE="letsencrypt" ;;
        3) CERT_MODE="custom" ;;
        *) CERT_MODE="self" ;;
    esac

    case "$CERT_MODE" in
        letsencrypt)
            local d
            while true; do
                ask_required "Domain name (certificate must exist for it)"
                d="$ANSWER"
                is_domain "$d" && break
                print_warning "Not a valid domain."
            done
            CERT_FILE="/etc/letsencrypt/live/${d}/fullchain.pem"
            KEY_FILE="/etc/letsencrypt/live/${d}/privkey.pem"
            if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
                print_warning "Certificate not found for $d."
                ask_required "Path to certificate (fullchain.pem)"
                CERT_FILE="$ANSWER"
                ask_required "Path to private key (privkey.pem)"
                KEY_FILE="$ANSWER"
            else
                install_le_renew_hook
            fi
            CERT_DOMAIN="$d"
            ;;
        custom)
            ask_required "Path to certificate (.crt/.pem)"
            CERT_FILE="$ANSWER"
            ask_required "Path to private key"
            KEY_FILE="$ANSWER"
            ;;
        self)
            local cn=""
            if [ "$need_domain" = "yes" ] || ask_yn "Use a domain name inside the certificate (SNI masquerade)?" n; then
                ask "Domain or CN for the certificate (empty = www.speedtest.net)"
                cn="$ANSWER"
            fi
            [ -z "$cn" ] && cn="www.speedtest.net"
            local base
            base="${TLS_DIR}/$(echo "$cn" | tr -c 'A-Za-z0-9.-' '_')"
            local out
            out=$(generate_self_signed_cert "$cn" "$base") || return 1
            if is_domain "$cn"; then CERT_DOMAIN="$cn"; fi
            CERT_FILE="${out%%|*}"
            KEY_FILE="${out##*|}"
            ;;
    esac

    if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
        print_error "Certificate files missing: $CERT_FILE / $KEY_FILE"
        return 1
    fi
    print_success "Certificate: $CERT_FILE"
    return 0
}

# ==============================================================================
#  GOST BINARY
# ==============================================================================
deploy_gost_binary() {
    if [ -x "$BIN_PATH" ]; then
        local v
        v=$("$BIN_PATH" -V 2>&1 | head -1)
        print_success "GOST already installed: ${v:-$BIN_PATH}"
        return 0
    fi
    install_gost_binary
}

install_gost_binary() {
    local arch version="$GOST_VERSION"
    arch=$(detect_arch)
    local base_url="https://github.com/ginuerzh/gost/releases/download/v${version}"
    local filename="gost_${version}_linux_${arch}.tar.gz"
    local tmpdir
    tmpdir=$(mktemp -d)

    print_step "Downloading GOST v${version} (${arch})..."
    local attempt
    for attempt in 1 2 3; do
        if curl -fsSL --retry 2 --connect-timeout 10 --max-time 180 \
            -o "${tmpdir}/gost.tar.gz" "${base_url}/${filename}"; then
            # checksum verification (best effort)
            if curl -fsSL --connect-timeout 10 --max-time 60 -o "${tmpdir}/checksums.txt" "${base_url}/checksums.txt" 2>/dev/null; then
                local want got
                want=$(awk -v f="$filename" '$2 == f || $2 == "*"f {print $1}' "${tmpdir}/checksums.txt" | head -1)
                got=$(sha256sum "${tmpdir}/gost.tar.gz" | awk '{print $1}')
                if [ -n "$want" ] && [ "$want" != "$got" ]; then
                    print_warning "Checksum mismatch, retrying (attempt $attempt)"
                    sleep 2
                    continue
                fi
            fi
            tar -xzf "${tmpdir}/gost.tar.gz" -C "$tmpdir" 2>/dev/null
            if [ -f "${tmpdir}/gost" ]; then
                install -m 0755 "${tmpdir}/gost" "$BIN_PATH"
                rm -rf "$tmpdir"
                print_success "GOST v${version} installed at $BIN_PATH"
                return 0
            fi
        fi
        print_warning "Attempt $attempt failed, retrying..."
        sleep 2
    done
    rm -rf "$tmpdir"
    print_error "Could not install GOST binary. Install it manually at $BIN_PATH"
    return 1
}

# ==============================================================================
#  KCP CONFIG (gost v2 only reads KCP options from a JSON file!)
# ==============================================================================
# write_kcp_config <path> <key> <mode> <crypt> <mtu> [fake_tcp]
write_kcp_config() {
    local path="$1" key="$2" mode="$3" crypt="$4" mtu="$5" fake="${6:-false}"
    # JSON-escape the key
    local esc="${key//\\/\\\\}"
    esc="${esc//\"/\\\"}"
    mkdir -p "$(dirname "$path")"
    cat >"$path" <<EOF
{
    "key": "${esc}",
    "crypt": "${crypt}",
    "mode": "${mode}",
    "mtu": ${mtu},
    "sndwnd": 2048,
    "rcvwnd": 2048,
    "datashard": 10,
    "parityshard": 3,
    "dscp": 0,
    "nocomp": true,
    "acknodelay": false,
    "nodelay": 1,
    "interval": 10,
    "resend": 2,
    "nc": 1,
    "sockbuf": 8388608,
    "smuxbuf": 8388608,
    "streambuf": 4194304,
    "smuxver": 1,
    "keepalive": 10,
    "snmplog": "",
    "snmpperiod": 60,
    "tcp": ${fake}
}
EOF
    chmod 600 "$path"
    echo "$path"
}

# ==============================================================================
#  SYSTEMD UNITS
# ==============================================================================
# write_unit <service> <description> <syslog-id> <arg> [arg...]
write_unit() {
    local svc="$1" desc="$2" tag="$3"
    shift 3
    local exec_line="$BIN_PATH" a
    for a in "$@"; do
        exec_line+=" $(systemd_quote "$a")"
    done

    cat >"${UNIT_DIR}/${svc}.service" <<EOF
[Unit]
Description=${desc}
Documentation=https://github.com/behzadea12/Gost-Tunnel-Manager
After=network-online.target nss-lookup.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
Type=simple
User=root
WorkingDirectory=${CONFIG_DIR}
ExecStart=${exec_line}
# keep the tunnel alive without hammering it: systemd restarts only when the
# process really dies, the watchdog handles "hung" states with rate limiting.
Restart=always
RestartSec=3
TimeoutStopSec=8
KillMode=mixed
LimitNOFILE=1048576
LimitNPROC=65535
TasksMax=infinity
OOMScoreAdjust=-500
Nice=-5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=${tag}

[Install]
WantedBy=multi-user.target
EOF
    chmod 644 "${UNIT_DIR}/${svc}.service"
}

restart_unit() {
    local svc="$1"
    systemctl daemon-reload
    systemctl enable "$svc" >/dev/null 2>&1
    systemctl restart "$svc" >/dev/null 2>&1
    local i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        service_active "$svc" && return 0
        sleep 0.4
    done
    return 1
}

# ==============================================================================
#  FIREWALL
# ==============================================================================
firewall_open() { # firewall_open <port> <tcp|udp|both>
    local port="$1" proto="$2" rc=0
    validate_port "$port" || return 1

    if command -v ufw >/dev/null 2>&1; then
        case "$proto" in
            tcp)  ufw allow "$port"/tcp >/dev/null 2>&1 ;;
            udp)  ufw allow "$port"/udp >/dev/null 2>&1 ;;
            both) ufw allow "$port"/tcp >/dev/null 2>&1
                  ufw allow "$port"/udp >/dev/null 2>&1 ;;
        esac
        print_ok "firewall (ufw): ${port}/${proto}"
        return 0
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        case "$proto" in
            tcp)  firewall-cmd -q --permanent --add-port="${port}/tcp" >/dev/null 2>&1 ;;
            udp)  firewall-cmd -q --permanent --add-port="${port}/udp" >/dev/null 2>&1 ;;
            both) firewall-cmd -q --permanent --add-port="${port}/tcp" >/dev/null 2>&1
                  firewall-cmd -q --permanent --add-port="${port}/udp" >/dev/null 2>&1 ;;
        esac
        firewall-cmd --reload >/dev/null 2>&1
        print_ok "firewall (firewalld): ${port}/${proto}"
        return 0
    fi

    local -a fams=()
    command -v iptables  >/dev/null 2>&1 && fams+=("iptables")
    command -v ip6tables >/dev/null 2>&1 && fams+=("ip6tables")
    local bin p
    for bin in "${fams[@]}"; do
        for p in tcp udp; do
            case "$proto" in
                both) ;;
                "$p") ;;
                *) continue ;;
            esac
            "$bin" -C INPUT -p "$p" --dport "$port" -j ACCEPT 2>/dev/null || {
                "$bin" -I INPUT -p "$p" --dport "$port" -j ACCEPT 2>/dev/null || rc=1
            }
        done
    done
    if [ ${#fams[@]} -gt 0 ] && [ $rc -eq 0 ]; then
        print_ok "firewall (${fams[*]}): ${port}/${proto}"
        command -v netfilter-persistent >/dev/null 2>&1 && netfilter-persistent save >/dev/null 2>&1
        command -v service >/dev/null 2>&1 && service iptables save >/dev/null 2>&1
    else
        print_warning "Could not add firewall rules automatically for ${port}/${proto}"
    fi
    return 0
}

firewall_close() { # firewall_close <port> <tcp|udp|both>
    local port="$1" proto="$2"
    if command -v ufw >/dev/null 2>&1; then
        [ "$proto" = "tcp" ] || [ "$proto" = "both" ] && ufw delete allow "$port"/tcp >/dev/null 2>&1
        [ "$proto" = "udp" ] || [ "$proto" = "both" ] && ufw delete allow "$port"/udp >/dev/null 2>&1
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
        [ "$proto" = "tcp" ] || [ "$proto" = "both" ] && firewall-cmd -q --permanent --remove-port="${port}/tcp" >/dev/null 2>&1
        [ "$proto" = "udp" ] || [ "$proto" = "both" ] && firewall-cmd -q --permanent --remove-port="${port}/udp" >/dev/null 2>&1
        firewall-cmd --reload >/dev/null 2>&1
    fi
    command -v iptables  >/dev/null 2>&1 && { [ "$proto" = "tcp" ] || [ "$proto" = "both" ] && iptables -D INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null; [ "$proto" = "udp" ] || [ "$proto" = "both" ] && iptables -D INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null; }
    command -v ip6tables >/dev/null 2>&1 && { [ "$proto" = "tcp" ] || [ "$proto" = "both" ] && ip6tables -D INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null; [ "$proto" = "udp" ] || [ "$proto" = "both" ] && ip6tables -D INPUT -p udp --dport "$port" -j ACCEPT 2>/dev/null; }
    return 0
}

# ==============================================================================
#  TUNNEL STATE (metadata + secrets, 0600)
# ==============================================================================
state_file() { echo "${STATE_DIR}/$1.env"; }

state_set() { # state_set <service> key=value ...
    local svc="$1"
    shift
    local f
    f=$(state_file "$svc")
    mkdir -p "$STATE_DIR"
    local line
    for line in "$@"; do
        local k="${line%%=*}" v="${line#*=}"
        v="${v//$'\n'/ }"
        if grep -q "^${k}=" "$f" 2>/dev/null; then
            local tmp
            tmp=$(mktemp)
            grep -v "^${k}=" "$f" >"$tmp"
            printf "%s='%s'\n" "$k" "$v" >>"$tmp"
            mv "$tmp" "$f"
        else
            printf "%s='%s'\n" "$k" "$v" >>"$f"
        fi
    done
    chmod 600 "$f"
}

state_get() { # state_get <service> <key> [default]
    local f
    f=$(state_file "$1")
    local v
    v=$(grep -m1 "^$2=" "$f" 2>/dev/null | cut -d= -f2-)
    v="${v#\'}"
    v="${v%\'}"
    echo "${v:-${3:-}}"
}

state_exists() { [ -f "$(state_file "$1")" ]; }

state_remove() { rm -f "$(state_file "$1")"; }

state_keys() { # all key names of a tunnel
    sed -n 's/^\([A-Z_]*\)=.*/\1/p' "$(state_file "$1")" 2>/dev/null
}

# load all state of a service into the environment (read-only use)
state_load() {
    local f
    f=$(state_file "$1")
    [ -f "$f" ] || return 1
    set -a
    # shellcheck disable=SC1090
    . "$f"
    set +a
    return 0
}

# ==============================================================================
#  PROFILE ENGINE
#  Every profile produces a matching pair (server node <-> client node), so a
#  protocol mismatch is no longer possible when the token import is used.
#  Table columns: id|label|family|scheme|class|note
# ==============================================================================
profiles_data() {
    cat <<'EOF'
kcp-fast3|Relay + KCP fast3 (UDP)|KCP|relay+kcp|udp|Lowest loss on bad links - best for gaming/download
kcp-fast2|Relay + KCP fast2 (UDP)|KCP|relay+kcp|udp|Slightly gentler than fast3
kcp-normal|Relay + KCP normal (UDP)|KCP|relay+kcp|udp|Most conservative KCP timing
kcp-manual|Relay + KCP manual (UDP)|KCP|relay+kcp|udp|Choose mode/MTU/crypt yourself
kcp-ftcp|Relay + KCP fake-TCP|KCP|relay+kcp|udp|KCP inside fake TCP (Linux) - hides UDP filtering
socks-kcp|SOCKS5 over KCP (proxy)|KCP|socks5+kcp|udp|Local SOCKS5 proxy over KCP (no port forwarding)
relay-tls|Relay + TLS|TLS|relay+tls|tcp|Recommended general purpose - fast & light
relay-mtls|Relay + multiplex TLS|TLS|relay+mtls|tcp|One TLS handshake for many connections (mux)
relay-otls|Relay + TLS obfuscation (otls)|TLS|relay+otls|tcp|Fake TLS handshake, no certificate needed
relay-ftcp|Relay + fake TCP (ftcp)|TLS|relay+ftcp|tcp|Raw TCP disguised as another protocol
relay-obfs4|Relay + obfs4|OBFS|relay+obfs4|tcp|Tor obfs4 transport - strongest stealth (needs server cert)
relay-mwss|Relay + multiplex WSS|WS|relay+mwss|tcp|Recommended vs DPI - looks like HTTPS browsing
relay-wss|Relay + WSS|WS|relay+wss|tcp|Websocket over TLS
relay-mws|Relay + multiplex WS|WS|relay+mws|tcp|Websocket without TLS (needs no cert)
relay-ws|Relay + WS|WS|relay+ws|tcp|Plain websocket
relay-h2|Relay + HTTP/2 tunnel|HTTP2|relay+h2|tcp|Real HTTP/2 stream with TLS
relay-h2c|Relay + HTTP/2 cleartext|HTTP2|relay+h2c|tcp|HTTP/2 without TLS
relay-quic|Relay + QUIC|QUIC|relay+quic|udp|Low latency, needs UDP to pass filtering
relay-ohttp|Relay + HTTP obfuscation (ohttp)|OBFS|relay+ohttp|tcp|Obfuscated HTTP/2-ish framing, no cert
forward-ssh|Forward + SSH|SSH|forward+ssh|tcp|SSH port forwarding (username + password)
ss-tcp|Shadowsocks (AEAD, TCP)|SS|ss|tcp|Classic shadowsocks (TCP forwarding only)
ss-tls|Shadowsocks over TLS|SS|ss+tls|tcp|SS inside TLS (TCP forwarding only)
ss-ws|Shadowsocks over WS|SS|ss+ws|tcp|SS inside websocket (TCP forwarding only)
socks-tls|SOCKS5 over TLS (proxy)|PROXY|socks5+tls|tcp|Local SOCKS5 proxy over TLS
EOF
}

# load_profile <id> : fills the P_* / flags globals
profile_load() {
    local id="$1" line
    line=$(profiles_data | awk -F'|' -v id="$id" '$1 == id {print; exit}')
    if [ -z "$line" ]; then
        # numeric fallback (keeps old habits: "12" -> 12th entry)
        if [[ "$id" =~ ^[0-9]+$ ]]; then
            line=$(profiles_data | sed -n "${id}p")
        fi
    fi
    [ -z "$line" ] && return 1

    P_ID=$(echo "$line" | cut -d'|' -f1)
    P_LABEL=$(echo "$line" | cut -d'|' -f2)
    P_FAMILY=$(echo "$line" | cut -d'|' -f3)
    P_SCHEME=$(echo "$line" | cut -d'|' -f4)
    P_CLASS=$(echo "$line" | cut -d'|' -f5)
    P_NOTE=$(echo "$line" | cut -d'|' -f6)

    # defaults
    P_KCP_MODE=""
    P_KCP_CRYPT="aes-128-gcm"
    P_FAKE_TCP="false"
    P_NEEDS_CERT="no"
    P_WS="no"
    P_MUX="no"
    P_OBFS="no"
    P_AUTH="userpass"
    P_SS_CIPHER=""
    P_MODE="forward"
    P_PATH=""
    P_TLS_VERIFY="false"
    P_SRV_EXTRA=""
    P_CLI_EXTRA=""
    P_MTU="1350"

    case "$P_ID" in
        kcp-fast3)  P_KCP_MODE="fast3" ;;
        kcp-fast2)  P_KCP_MODE="fast2" ;;
        kcp-normal) P_KCP_MODE="normal" ;;
        kcp-manual) P_KCP_MODE="manual" ;;
        kcp-ftcp)   P_KCP_MODE="fast3"; P_FAKE_TCP="true" ;;
        socks-kcp)  P_KCP_MODE="fast3"; P_MODE="proxy" ;;
    esac

    case "$P_SCHEME" in
        *obfs4*) P_OBFS="yes" ;;
    esac
    case "$P_SCHEME" in
        relay+ws|relay+wss|relay+mws|relay+mwss|ss+ws|relay+h2|relay+h2c)
            P_WS="yes" ;;
    esac
    case "$P_SCHEME" in
        relay+mtls|relay+mws|relay+mwss) P_MUX="yes" ;;
    esac
    case "$P_SCHEME" in
        relay+tls|relay+mtls|relay+wss|relay+mwss|relay+h2|relay+quic|ss+tls|socks5+tls)
            P_NEEDS_CERT="yes" ;;
    esac
    case "$P_SCHEME" in
        relay+otls|relay+ftcp|relay+h2c|relay+ohttp) P_NEEDS_CERT="no" ;;
    esac
    case "$P_ID" in
        ss-tcp|ss-tls|ss-ws)
            P_AUTH="ss"
            P_SS_CIPHER="aes-256-gcm"
            ;;
    esac
    case "$P_ID" in
        socks-kcp|socks-tls) P_MODE="proxy" ;;
    esac
    return 0
}

# interactive profile picker -> sets P_* (loads the chosen profile)
select_tunnel_profile() {
    local line count=0 id num family last_family=""
    declare -A id_by_num
    echo "" >&2
    print_step "Tunnel profiles" >&2
    echo -e "${BLUE}────────────────────────────────────────────────────────────${NC}" >&2
    while IFS='|' read -r id label family scheme class note; do
        [ -z "$id" ] && continue
        if [ "$family" != "$last_family" ]; then
            echo -e "\n${CYAN}► ${family} family${NC}" >&2
            last_family="$family"
        fi
        count=$((count + 1))
        id_by_num[$count]="$id"
        printf "  ${WHITE}[%2d]${NC} %-34s ${DIM}%s${NC}\n" "$count" "$label" "$note" >&2
    done < <(profiles_data)
    echo -e "\n${BLUE}────────────────────────────────────────────────────────────${NC}" >&2

    local default_num
    default_num=$(profiles_data | awk -F'|' '$1 == "relay-mwss" {print NR}')
    ask_choice "Profile number (1-${count})" "$(seq -s' ' 1 "$count")" "${default_num:-1}"
    num="$ANSWER"
    id="${id_by_num[$num]}"
    profile_load "$id" || { print_error "Internal error: unknown profile"; return 1; }

    # profile specific extra questions
    if [ "$P_ID" = "kcp-manual" ]; then
        ask_choice "KCP mode (normal/fast/fast2/fast3)" "normal fast fast2 fast3" "fast3"
        P_KCP_MODE="$ANSWER"
        ask "KCP MTU (use 1350, or 1332 behind PPPoE/IPv6-only paths)" "1350"
        validate_port "$ANSWER" 2>/dev/null && P_MTU="$ANSWER"
        ask_choice "KCP crypt" "aes-128-gcm aes-256-gcm chacha20 none" "aes-128-gcm"
        P_KCP_CRYPT="$ANSWER"
    fi
    print_success "Profile: ${P_LABEL}  (${P_SCHEME})"
    return 0
}

# ==============================================================================
#  NODE / COMMAND BUILDERS
# ==============================================================================
# Auth expression used in the node URL (already URL-safe by construction).
node_userinfo() {
    local user="${1:-${TUNNEL_USER:-gost}}"
    case "$P_AUTH" in
        ss)
            printf '%s:%s@' "$P_SS_CIPHER" "$PASSWORD"
            ;;
        userpass)
            [ -z "$user" ] && user="${TUNNEL_USER:-gost}"
            printf '%s:%s@' "$user" "$PASSWORD"
            ;;
        *)
            printf ''
            ;;
    esac
}

# Parameter helpers shared by both sides
profile_transport_params() {
    local side="$1" query=""          # side: server|client

    case "$P_SCHEME" in
        *+kcp*)
            query=$(q_append "$query" "c=${KCP_CFG_FILE}")
            ;;
    esac
    if [ "$P_OBFS" = "yes" ]; then
        mkdir -p "${OBFS_DIR}" 2>/dev/null   # obfs4 needs a writable state dir
        query=$(q_append "$query" "state-dir=${OBFS_DIR}")
    fi
    if [ "$P_WS" = "yes" ]; then
        [ -z "$P_PATH" ] && P_PATH="/ws"
        query=$(q_append "$query" "path=${P_PATH}")
        if [ "$side" = "server" ]; then
            query=$(q_append "$query" "rbuf=16384&wbuf=16384")
        else
            query=$(q_append "$query" "rbuf=16384&wbuf=16384")
            [ -n "$CLIENT_HOST_HEADER" ] && query=$(q_append "$query" "host=${CLIENT_HOST_HEADER}")
        fi
    fi
    if [ "$P_MUX" = "yes" ]; then
        query=$(q_append "$query" "ping=30s")
    fi
    case "$P_SCHEME" in
        relay+quic)
            if [ "$side" = "server" ]; then
                query=$(q_append "$query" "keepalive=true&ttl=10s")
            else
                query=$(q_append "$query" "keepalive=true&ttl=10s&idle=30s&timeout=10s")
            fi
            ;;
    esac

    if [ "$side" = "server" ]; then
        # server side needs the certificate for every TLS based transport
        if [ "$P_NEEDS_CERT" = "yes" ]; then
            query=$(q_append "$query" "cert=${CERT_FILE}&key=${KEY_FILE}")
        fi
    else
        # client side: dial timeout keeps a dead path from hanging a connection
        query=$(q_append "$query" "timeout=10s")
        # fast connect for relay protocol (removes the first-packet wait)
        case "$P_SCHEME" in
            relay*) query=$(q_append "$query" "nodelay=true") ;;
        esac
        if [ "$P_NEEDS_CERT" = "yes" ]; then
            if [ "$P_TLS_VERIFY" = "true" ]; then
                query=$(q_append "$query" "secure=true")
            fi
        fi
        if [ "$P_OBFS" = "yes" ]; then
            if [ -n "$OBFS4_CLIENT_CERT" ]; then
                query=$(q_append "$query" "cert=${OBFS4_CLIENT_CERT}&iat-mode=0")
            else
                print_warning "No obfs4 certificate supplied - the client will not authenticate" >&2
            fi
        fi
    fi
    [ -n "$P_SRV_EXTRA" ] && [ "$side" = "server" ] && query=$(q_append "$query" "$P_SRV_EXTRA")
    [ -n "$P_CLI_EXTRA" ] && [ "$side" = "client" ] && query=$(q_append "$query" "$P_CLI_EXTRA")
    printf '%s' "$query"
}

# build_server_node : uses BIND_ADDR, TUNNEL_PORT, PASSWORD, CERT_FILE, KCP_CFG_FILE
build_server_node() {
    local query node
    query=$(profile_transport_params server)
    node="${P_SCHEME}://$(node_userinfo gost)${BIND_ADDR}:${TUNNEL_PORT}"
    [ -n "$query" ] && node="${node}?${query}"
    printf '%s' "$node"
}

# build_client_node : uses REMOTE_HOSTS (array), TUNNEL_PORT, PASSWORD
build_client_node() {
    local query node first entry ip_list=""
    local -a entries=()

    for host in "${REMOTE_HOSTS[@]}"; do
        entries+=("$(ip_list_entry "$host" "$TUNNEL_PORT")")
    done
    first="${REMOTE_HOSTS[0]}"

    query=$(profile_transport_params client)
    if [ "${#entries[@]}" -gt 1 ]; then
        ip_list=$(IFS=','; echo "${entries[*]}")
        query=$(q_append "$query" "ip=${ip_list}&strategy=round&max_fails=2&fail_timeout=30s")
    fi
    node="${P_SCHEME}://$(node_userinfo "${TUNNEL_USER:-gost}")$(url_host "$first"):${TUNNEL_PORT}"
    [ -n "$query" ] && node="${node}?${query}"
    printf '%s' "$node"
}

# If certificate verification is requested, the TLS SNI is taken from the node
# address, so the domain has to be the first host (IPs move into the ip= list).
ensure_sni_first() {
    local dome="$1" h
    [ -z "$dome" ] && return 0
    [ "${#REMOTE_HOSTS[@]}" -eq 0 ] && return 0
    local -a rest=()
    for h in "${REMOTE_HOSTS[@]}"; do
        [ "$(strip_brackets "$h")" = "$(strip_brackets "$dome")" ] && continue
        rest+=("$h")
    done
    REMOTE_HOSTS=("$dome" "${rest[@]}")
}

# Forward spec helpers ---------------------------------------------------------
# FORWARD_SPEC is stored as: port:proto:target;port:proto:target ...
parse_forward_spec() { # -> fills FW_PORTS FW_PROTOS FW_TARGETS
    FW_PORTS=(); FW_PROTOS=(); FW_TARGETS=()
    local item
    [ -z "$1" ] && return 0
    IFS=';' read -ra __fws <<<"$1"
    for item in "${__fws[@]}"; do
        [ -z "$item" ] && continue
        FW_PORTS+=("$(echo "$item" | cut -d: -f1)")
        FW_PROTOS+=("$(echo "$item" | cut -d: -f2)")
        FW_TARGETS+=("$(echo "$item" | cut -d: -f3-)")
    done
    return 0
}

build_client_args() { # -> prints one arg per line
    local -a args=("-L")
    local i port proto target

    if [ "$P_MODE" = "proxy" ] || [ "${#FW_PORTS[@]}" -eq 0 ]; then
        local auth="" bind="127.0.0.1"
        [ -n "${PROXY_AUTH:-}" ] && auth="${PROXY_AUTH}@"
        # proxy profiles honour their bind scope; a tunnel with no forwarded port
        # falls back to a local SOCKS5 (because "gost -F ..." alone dies with
        # "invalid config")
        [ "$P_MODE" = "proxy" ] && bind="${PROXY_BIND-127.0.0.1}"
        printf '%s\n' "-L" "socks5://${auth}${bind}:${LOCAL_PROXY_PORT:-1080}"
    else
        for i in "${!FW_PORTS[@]}"; do
            port="${FW_PORTS[$i]}"; proto="${FW_PROTOS[$i]}"; target="${FW_TARGETS[$i]}"
            case "$proto" in
                udp)
                    printf '%s\n' "-L" "udp://:${port}/${target}?ttl=180s"
                    ;;
                *)
                    printf '%s\n' "-L" "tcp://:${port}/${target}"
                    ;;
            esac
        done
    fi
    printf '%s\n' "-F" "$CLIENT_NODE"
}

# ==============================================================================
#  CONFIG TOKEN (server -> client one-paste hand-off)
# ==============================================================================
token_make() { # token_make <service>
    local svc="$1" payload
    local scheme profile hosts port pass obfs kcpdom cert_domain kcp_mode kcp_crypt mtu
    scheme=$(state_get "$svc" SCHEME)
    profile=$(state_get "$svc" PROFILE)
    hosts=$(state_get "$svc" HOSTS)
    port=$(state_get "$svc" PORT)
    pass=$(state_get "$svc" PASSWORD)
    obfs=$(state_get "$svc" OBFS4_CERT)
    cert_domain=$(state_get "$svc" CERT_DOMAIN)
    kcp_mode=$(state_get "$svc" KCP_MODE)
    kcp_crypt=$(state_get "$svc" KCP_CRYPT)
    mtu=$(state_get "$svc" KCP_MTU)
    local user
    user=$(state_get "$svc" USER gost)
    payload="v1;profile=${profile};scheme=${scheme};hosts=${hosts};port=${port};pass=${pass};user=${user};obfs4=${obfs};domain=${cert_domain};kcp_mode=${kcp_mode};kcp_crypt=${kcp_crypt};mtu=${mtu}"
    printf 'GM1:%s' "$(printf '%s' "$payload" | base64 | tr -d '\n')"
}

token_parse() { # token_parse <token> -> sets TK_*
    local tok="$1" payload kv
    tok="${tok#GM1:}"
    payload=$(printf '%s' "$tok" | base64 -d 2>/dev/null) || return 1
    [ -z "$payload" ] && return 1
    TK_PROFILE=""; TK_SCHEME=""; TK_HOSTS=""; TK_PORT=""; TK_PASS=""
    TK_OBFS4=""; TK_DOMAIN=""; TK_KCP_MODE=""; TK_KCP_CRYPT=""; TK_MTU=""; TK_USER=""
    local -a parts
    IFS=';' read -ra parts <<<"$payload"
    for kv in "${parts[@]}"; do
        case "$kv" in
            profile=*)   TK_PROFILE="${kv#*=}" ;;
            scheme=*)    TK_SCHEME="${kv#*=}" ;;
            hosts=*)     TK_HOSTS="${kv#*=}" ;;
            port=*)      TK_PORT="${kv#*=}" ;;
            pass=*)      TK_PASS="${kv#*=}" ;;
            obfs4=*)     TK_OBFS4="${kv#*=}" ;;
            domain=*)    TK_DOMAIN="${kv#*=}" ;;
            kcp_mode=*)  TK_KCP_MODE="${kv#*=}" ;;
            kcp_crypt=*) TK_KCP_CRYPT="${kv#*=}" ;;
            mtu=*)       TK_MTU="${kv#*=}" ;;
            user=*)      TK_USER="${kv#*=}" ;;
        esac
    done
    [ -n "$TK_PROFILE" ] && [ -n "$TK_HOSTS" ] && [ -n "$TK_PASS" ]
}

print_token_block() {
    local svc="$1" tok
    tok=$(token_make "$svc")
    echo ""
    echo -e "${WHITE}── client config token (paste it on the Iran server) ─────────${NC}"
    echo -e "${GREEN}${tok}${NC}"
    echo -e "${DIM}usage on the client:  gost-manager  ->  [3] Import server token${NC}"
    echo ""
}

# ==============================================================================
#  HOST:PORT VALIDATION FOR FORWARD TARGETS
# ==============================================================================
is_hostport() {
    local t="$1" h p
    case "$t" in
        \[*\]:*) h="${t#\[}"; h="${h%%\]*}"; p="${t##*\]:}" ;;
        *:*)     h="${t%:*}"; p="${t##*:}" ;;
        *)       return 1 ;;
    esac
    validate_host "$h" && validate_port "$p"
}

# ==============================================================================
#  SERVER SETUP (Kharej / foreign node)
# ==============================================================================
setup_server() {
    check_root
    setup_environment
    deploy_gost_binary || return 1

    show_banner
    title "SERVER TUNNEL SETUP  (Kharej / foreign)"

    # ---- 1. profile -----------------------------------------------------------
    echo -e "${CYAN}Step 1/6 - tunnel profile${NC}"
    select_tunnel_profile || return 1

    # ---- 2. listen port -------------------------------------------------------
    echo ""
    echo -e "${CYAN}Step 2/6 - listen port${NC}"
    ask "Listen port (443 / 8443 / 2083 work well)" "8443"
    validate_port "$ANSWER" || { print_error "Invalid port"; return 1; }
    TUNNEL_PORT="$ANSWER"
    print_success "Listen port: ${TUNNEL_PORT}"

    # ---- 3. bind family -------------------------------------------------------
    echo ""
    echo -e "${CYAN}Step 3/6 - address family${NC}"
    echo -e "${WHITE}[1]${NC} IPv4 + IPv6 (dual stack, recommended)"
    echo -e "${WHITE}[2]${NC} IPv4 only"
    echo -e "${WHITE}[3]${NC} IPv6 only"
    ask_choice "Bind mode" "1 2 3" "1"
    case "$ANSWER" in
        2) BIND_ADDR="0.0.0.0"; BIND_LABEL="IPv4 only" ;;
        3)
            if ! ipv6_available; then
                print_warning "IPv6 is disabled on this host - falling back to dual stack"
                BIND_ADDR=""; BIND_LABEL="dual stack"
            else
                BIND_ADDR="[::]"; BIND_LABEL="IPv6 only"
            fi
            ;;
        *) BIND_ADDR=""; BIND_LABEL="dual stack (0.0.0.0 + [::])" ;;
    esac
    print_success "Bind: ${BIND_LABEL}"

    # ---- 4. password ----------------------------------------------------------
    echo ""
    echo -e "${CYAN}Step 4/6 - authentication${NC}"
    TUNNEL_USER="gost"
    local auto_pass
    auto_pass=$(generate_password)
    echo -e "${WHITE}Generated password:${NC} ${GREEN}${auto_pass}${NC}"
    if ask_yn "Use this password?" y; then
        PASSWORD="$auto_pass"
    else
        ask_password "Custom password (4-128 chars, A-Z a-z 0-9 . _ ~ ! * + = -)" ""
        PASSWORD="$ANSWER"
    fi

    # ---- 5. certificate -------------------------------------------------------
    P_CERT_DOMAIN=""
    CERT_FILE=""; KEY_FILE=""
    if [ "$P_NEEDS_CERT" = "yes" ]; then
        echo ""
        echo -e "${CYAN}Step 5/6 - certificate${NC}"
        select_certificate_mode yes || return 1
        if [ -n "${CERT_DOMAIN:-}" ]; then
            P_CERT_DOMAIN="$CERT_DOMAIN"
        fi
    else
        echo ""
        print_info "Profile '${P_ID}' does not need a TLS certificate."
    fi

    # ---- 6. addresses that the client should use ------------------------------
    echo ""
    echo -e "${CYAN}Step 6/6 - reachable address(es) of this server${NC}"
    local pub4 pub6
    pub4=$(detect_public_ip 4)
    pub6=$(detect_public_ip 6)
    print_info "Detected IPv4: ${pub4:-none}"
    print_info "Detected IPv6: ${pub6:-none}"

    local hosts_csv=""
    if ask_yn "Advertise the detected address(es) to the client?" y; then
        [ -n "$pub4" ] && hosts_csv="$pub4"
        [ -n "$pub6" ] && hosts_csv="${hosts_csv:+$hosts_csv,}$pub6"
    fi
    if ask_yn "Add a domain name (DNS A/AAAA record pointing here)?" n; then
        ask_required "Domain (e.g. kharej.example.com)"
        if is_domain "$ANSWER"; then
            hosts_csv="${hosts_csv:+$hosts_csv,}$ANSWER"
            [ -z "$P_CERT_DOMAIN" ] && P_CERT_DOMAIN="$ANSWER"
        else
            print_warning "Invalid domain, skipped"
        fi
    fi
    while [ -z "$hosts_csv" ]; do
        ask_required "At least one address/domain the client can use"
        if validate_host_list "$ANSWER"; then
            hosts_csv=$(echo "$ANSWER" | tr -d ' ')
        else
            print_warning "Invalid address list"
        fi
    done
    HOSTS_CSV="$hosts_csv"
    print_success "Client will connect to: ${HOSTS_CSV}"

    # ---- build everything -----------------------------------------------------
    local svc
    svc=$(sanitize_service_name "gost-server-${P_ID}-${TUNNEL_PORT}")
    KCP_CFG_FILE=""
    if [[ "$P_SCHEME" == *+kcp* ]]; then
        KCP_CFG_FILE="${KCP_DIR}/${svc}.json"
        write_kcp_config "$KCP_CFG_FILE" "$PASSWORD" "$P_KCP_MODE" "$P_KCP_CRYPT" "$P_MTU" "$P_FAKE_TCP" >/dev/null
        print_success "KCP config: $KCP_CFG_FILE (mode=${P_KCP_MODE}, crypt=${P_KCP_CRYPT}, mtu=${P_MTU}, sockbuf=8MB)"
    fi
    if [ "$P_OBFS" = "yes" ]; then mkdir -p "$OBFS_DIR"; fi
    OBFS4_CLIENT_CERT=""

    local node
    node=$(build_server_node)
    print_info "Server node: ${node}"

    write_unit "$svc" "Gost Server - ${P_LABEL} on ${TUNNEL_PORT}" "gost-server" -L "$node"

    # firewall
    echo ""
    case "$P_CLASS" in
        udp) firewall_open "$TUNNEL_PORT" "udp" ;;
        *)   firewall_open "$TUNNEL_PORT" "tcp" ;;
    esac

    if ! restart_unit "$svc"; then
        print_error "Service failed to start"
        journalctl -u "$svc" -n 25 --no-pager
        unit_keep_or_remove "$svc"
        pause
        return 1
    fi
    print_success "Service started: ${svc}"

    # obfs4: grab the generated certificate so the client can authenticate
    OBFS4_CERT=""
    if [ "$P_OBFS" = "yes" ]; then
        OBFS4_CERT=$(capture_obfs4_cert "$svc")
        if [ -n "$OBFS4_CERT" ]; then
            print_success "obfs4 certificate captured (persisted in ${OBFS_DIR})"
        else
            print_warning "Could not read the obfs4 certificate from the journal yet."
            print_info "Later: [4] Manage tunnels -> show config, it will appear there."
        fi
    fi

    state_set "$svc" \
        "ROLE=server" \
        "PROFILE=${P_ID}" \
        "SCHEME=${P_SCHEME}" \
        "PORT=${TUNNEL_PORT}" \
        "PASSWORD=${PASSWORD}" \
        "USER=${TUNNEL_USER:-gost}" \
        "HOSTS=${HOSTS_CSV}" \
        "BIND=${BIND_ADDR}" \
        "CLASS=${P_CLASS}" \
        "KCP_MODE=${P_KCP_MODE}" \
        "KCP_CRYPT=${P_KCP_CRYPT}" \
        "KCP_MTU=${P_MTU}" \
        "OBFS4_CERT=${OBFS4_CERT}" \
        "CERT_DOMAIN=${P_CERT_DOMAIN}" \
        "CERT_FILE=${CERT_FILE}" \
        "KEY_FILE=${KEY_FILE}" \
        "CREATED=$(date '+%Y-%m-%d %H:%M:%S')"

    log_msg "server tunnel created: ${svc} profile=${P_ID} port=${TUNNEL_PORT}"

    echo ""
    hr
    echo -e "${WHITE}              SERVER TUNNEL READY${NC}"
    hr
    echo -e "${WHITE}Service:${NC}    ${svc}"
    echo -e "${WHITE}Profile:${NC}    ${P_LABEL}  (${P_SCHEME})"
    echo -e "${WHITE}Listen:${NC}     ${BIND_LABEL} port ${TUNNEL_PORT}/${P_CLASS}"
    echo -e "${WHITE}Addresses:${NC}  ${HOSTS_CSV}"
    echo -e "${WHITE}Password:${NC}   ${PASSWORD}"
    [ -n "${P_CERT_DOMAIN}" ] && echo -e "${WHITE}SNI/cert:${NC}   ${P_CERT_DOMAIN}"
    [ "$P_OBFS" = "yes" ] && echo -e "${WHITE}obfs4 cert:${NC} ${OBFS4_CERT:-pending}"
    hr
    echo -e "${YELLOW}  [!] Keep the password/token below - the client needs it.${NC}"

    print_token_block "$svc"
    register_watchdog_for "$svc"
    pause
}

# keep a broken unit for inspection unless the user removes it
unit_keep_or_remove() {
    local svc="$1"
    if ask_yn "Remove the broken unit ${svc}?" y; then
        systemctl disable "$svc" >/dev/null 2>&1
        rm -f "${UNIT_DIR}/${svc}.service"
        systemctl daemon-reload
        print_success "Removed"
    fi
}

capture_obfs4_cert() {
    local svc="$1" cert="" i
    for i in 1 2 3 4 5 6 7 8 9 10; do
        cert=$(journalctl -u "$svc" -o cat --no-pager -n 400 2>/dev/null |
            grep -o 'cert=[^& ]*' | tail -1 | cut -d= -f2-)
        [ -n "$cert" ] && break
        sleep 0.5
    done
    printf '%s' "$cert"
}

# ==============================================================================
#  CLIENT SETUP (Iran node)
# ==============================================================================
setup_client() {
    check_root
    setup_environment
    deploy_gost_binary || return 1

    show_banner
    title "CLIENT TUNNEL SETUP  (Iran)"

    echo -e "${WHITE}[1]${NC} Import config token from the server  (recommended)"
    echo -e "${WHITE}[2]${NC} Configure manually"
    ask_choice "Select" "1 2" "1"
    if [ "$ANSWER" = "1" ]; then
        setup_client_from_token
        return
    fi
    setup_client_manual
}

setup_client_from_token() {
    echo ""
    echo -e "${CYAN}Step 1/4 - paste the token printed by the server${NC}"
    ask_required "Token (starts with GM1:)"
    local tok="$ANSWER"
    if ! token_parse "$tok"; then
        print_error "Invalid token"
        pause
        return 1
    fi
    profile_load "$TK_PROFILE" || { print_error "Unknown profile in token: $TK_PROFILE"; pause; return 1; }

    print_success "Profile: ${P_LABEL} (${P_SCHEME})"
    print_info "Server port: ${TK_PORT}"

    TUNNEL_PORT="$TK_PORT"
    PASSWORD="$TK_PASS"
    TUNNEL_USER="${TK_USER:-gost}"
    OBFS4_CLIENT_CERT="$TK_OBFS4"
    [ -n "$TK_KCP_MODE" ] && P_KCP_MODE="$TK_KCP_MODE"
    [ -n "$TK_KCP_CRYPT" ] && P_KCP_CRYPT="$TK_KCP_CRYPT"
    [ -n "$TK_MTU" ] && P_MTU="$TK_MTU"

    # remote hosts (keep only what is reachable from here)
    local -a all=()
    local h
    IFS=',' read -ra all <<<"$TK_HOSTS"
    REMOTE_HOSTS=()
    for h in "${all[@]}"; do
        h=$(echo "$h" | tr -d ' ')
        [ -z "$h" ] && continue
        REMOTE_HOSTS+=("$h")
    done
    if [ "${#REMOTE_HOSTS[@]}" -gt 1 ] && ask_yn "Enable automatic failover between ${#REMOTE_HOSTS[@]} server addresses?" y; then
        print_success "Failover enabled (strategy=round, max_fails=2)"
    else
        REMOTE_HOSTS=("${REMOTE_HOSTS[0]}")
    fi
    print_success "Remote: ${REMOTE_HOSTS[*]}:${TUNNEL_PORT}"

    if [ -n "$TK_DOMAIN" ] && [ "$P_NEEDS_CERT" = "yes" ]; then
        if ask_yn "Verify the server certificate (only works with a real cert for ${TK_DOMAIN})?" n; then
            P_TLS_VERIFY="true"
            CLIENT_HOST_HEADER="$TK_DOMAIN"
            ensure_sni_first "$TK_DOMAIN"
        fi
    fi

    # forward ports
    echo ""
    echo -e "${CYAN}Step 2/4 - ports to open on this Iran server${NC}"
    if [ "$P_MODE" = "proxy" ]; then
        collect_proxy_settings
    else
        collect_forward_ports
    fi

    # obfs4 needs a cert
    if [ "$P_OBFS" = "yes" ] && [ -z "$OBFS4_CLIENT_CERT" ] && [ "$P_SCHEME" != *otls* ] && [ "$P_SCHEME" != *ohttp* ]; then
        ask "obfs4 cert from the server (leave empty if not available)" ""
        OBFS4_CLIENT_CERT="$ANSWER"
    fi

    finish_client_setup
}

setup_client_manual() {
    echo ""
    echo -e "${CYAN}Step 1/6 - tunnel profile (must match the server)${NC}"
    select_tunnel_profile || return 1

    echo ""
    echo -e "${CYAN}Step 2/6 - remote server address (foreign / Kharej)${NC}"
    echo -e "${DIM}IPv4, IPv6 ([2001:db8::1] or plain) or a domain.${NC}"
    echo -e "${DIM}Several comma-separated values enable automatic failover.${NC}"
    local hosts_in
    while true; do
        ask_required "Remote address(es)"
        hosts_in=$(echo "$ANSWER" | tr -d ' ')
        if validate_host_list "$hosts_in"; then break; fi
        print_warning "Invalid address list"
    done
    REMOTE_HOSTS=()
    local h
    IFS=',' read -ra __hs <<<"$hosts_in"
    for h in "${__hs[@]}"; do REMOTE_HOSTS+=("$h"); done

    echo ""
    echo -e "${CYAN}Step 3/6 - tunnel port${NC}"
    ask "Tunnel port" "8443"
    validate_port "$ANSWER" || { print_error "Invalid port"; return 1; }
    TUNNEL_PORT="$ANSWER"

    TUNNEL_USER="gost"

    echo ""
    echo -e "${CYAN}Step 4/6 - password${NC}"
    ask_password "Password (same as the server)" ""

    if [[ "$P_SCHEME" == *+kcp* ]] || [ "$P_ID" = "kcp-manual" ]; then
        echo ""
        echo -e "${CYAN}KCP settings (must match the server)${NC}"
        if [ "$P_KCP_MODE" = "manual" ]; then
            ask_choice "KCP mode" "normal fast fast2 fast3" "fast3"
            P_KCP_MODE="$ANSWER"
            ask "KCP MTU" "1350"
            P_MTU="$ANSWER"
            ask_choice "KCP crypt" "aes-128-gcm aes-256-gcm chacha20 none" "aes-128-gcm"
            P_KCP_CRYPT="$ANSWER"
        else
            print_info "Using ${P_KCP_MODE} / ${P_KCP_CRYPT} / mtu ${P_MTU} (server defaults of this profile)"
        fi
    fi

    if [ "$P_NEEDS_CERT" = "yes" ] && ask_yn "Verify the server certificate (real cert / matching domain only)?" n; then
        P_TLS_VERIFY="true"
        ask_required "SNI / domain of the certificate"
        CLIENT_HOST_HEADER="$ANSWER"
        ensure_sni_first "$CLIENT_HOST_HEADER"
    fi

    if [ "$P_OBFS" = "yes" ]; then
        echo ""
        ask_required "obfs4 cert from the server (see server output / show config)"
        OBFS4_CLIENT_CERT="$ANSWER"
    fi

    echo ""
    echo -e "${CYAN}Step 5/6 - ports to open on this Iran server${NC}"
    if [ "$P_MODE" = "proxy" ]; then
        collect_proxy_settings
    else
        collect_forward_ports
    fi

    finish_client_setup
}

collect_proxy_settings() {
    PROXY_BIND="127.0.0.1"
    PROXY_AUTH=""
    ask "Local SOCKS5 port" "1080"
    validate_port "$ANSWER" && LOCAL_PROXY_PORT="$ANSWER" || LOCAL_PROXY_PORT="1080"
    echo -e "${WHITE}[1]${NC} Bind to 127.0.0.1 only  ${DIM}(safest, use it with a local client)${NC}"
    echo -e "${WHITE}[2]${NC} Bind to all interfaces ${DIM}(share it - password is enforced)${NC}"
    ask_choice "Listen scope" "1 2" "1"
    if [ "$ANSWER" = "2" ]; then
        PROXY_BIND=""
        PROXY_AUTH="proxy:$(generate_password)"
        print_success "SOCKS5 auth: ${PROXY_AUTH}"
        firewall_open "$LOCAL_PROXY_PORT" tcp
    else
        print_success "SOCKS5 on 127.0.0.1:${LOCAL_PROXY_PORT} (local only)"
    fi
}

collect_forward_ports() {
    local ports_in
    while true; do
        ask "Forward ports, comma separated (e.g. 443,2083,20022)" "443"
        ports_in=$(clean_port_list "$ANSWER")
        [ -n "$ports_in" ] && break
        # gost refuses to start without at least one listener ("invalid config"),
        # so an empty list is not an option here.
        print_warning "At least one valid port is required (1-65535)."
    done
    FORWARD_SPEC=""
    local port proto_choice target
    local -a ports
    IFS=',' read -ra ports <<<"$ports_in"
    echo ""
    echo -e "${WHITE}For every port: protocol (1=TCP 2=UDP 3=both) and target on the far side.${NC}"
    echo -e "${DIM}The target is resolved *behind* the tunnel (usually 127.0.0.1:<same port>).${NC}"
    for port in "${ports[@]}"; do
        echo ""
        echo -e "${CYAN}Port ${port}${NC}"
        ask_choice "Protocol (1=TCP, 2=UDP, 3=TCP+UDP)" "1 2 3" "1"
        proto_choice="$ANSWER"
        ask "Target on the far side" "127.0.0.1:${port}"
        target="${ANSWER#*://}"
        if ! is_hostport "$target"; then
            print_warning "Invalid target, using 127.0.0.1:${port}"
            target="127.0.0.1:${port}"
        fi
        case "$proto_choice" in
            2) FORWARD_SPEC="${FORWARD_SPEC:+$FORWARD_SPEC;}$port:udp:$target" ;;
            3) FORWARD_SPEC="${FORWARD_SPEC:+$FORWARD_SPEC;}$port:tcp:$target;$port:udp:$target" ;;
            *) FORWARD_SPEC="${FORWARD_SPEC:+$FORWARD_SPEC;}$port:tcp:$target" ;;
        esac
        case "$proto_choice" in
            2) firewall_open "$port" udp ;;
            3) firewall_open "$port" both ;;
            *) firewall_open "$port" tcp ;;
        esac
    done
    case "$FORWARD_SPEC" in
        *:udp:*)
            case "$P_SCHEME" in
                relay*|socks5*) ;;
                *) print_warning "UDP forwarding is only reliable with relay-* profiles (current: ${P_SCHEME})." ;;
            esac
            ;;
    esac
    print_success "Forwarding: ${FORWARD_SPEC}"
}

finish_client_setup() {
    local svc
    svc=$(sanitize_service_name "gost-client-${P_ID}-${TUNNEL_PORT}")

    # IMPORTANT: expand the forward spec into FW_PORTS/FW_PROTOS/FW_TARGETS
    # before build_client_args, otherwise the generated unit has no -L and
    # gost dies with "invalid config".
    FW_PORTS=(); FW_PROTOS=(); FW_TARGETS=()
    if [ "${P_MODE:-forward}" != "proxy" ] && [ -n "${FORWARD_SPEC:-}" ]; then
        parse_forward_spec "$FORWARD_SPEC"
    fi

    KCP_CFG_FILE=""
    if [[ "$P_SCHEME" == *+kcp* ]]; then
        KCP_CFG_FILE="${KCP_DIR}/${svc}.json"
        write_kcp_config "$KCP_CFG_FILE" "$PASSWORD" "$P_KCP_MODE" "$P_KCP_CRYPT" "$P_MTU" "$P_FAKE_TCP" >/dev/null
        print_success "KCP config: $KCP_CFG_FILE"
    fi
    if [ "$P_OBFS" = "yes" ]; then mkdir -p "$OBFS_DIR"; fi

    CLIENT_NODE=$(build_client_node)
    print_info "Chain node: ${CLIENT_NODE}"

    local -a cargs=()
    mapfile -t cargs < <(build_client_args)
    print_info "Command: ${BIN_PATH} ${cargs[*]}"

    write_unit "$svc" "Gost Client - ${P_LABEL} to ${REMOTE_HOSTS[0]}:${TUNNEL_PORT}" "gost-client" "${cargs[@]}"

    if ! restart_unit "$svc"; then
        print_error "Service failed to start"
        journalctl -u "$svc" -n 25 --no-pager
        unit_keep_or_remove "$svc"
        pause
        return 1
    fi
    print_success "Service started: ${svc}"

    # sanity checks
    sleep 1
    if [ "$P_MODE" != "proxy" ] && [ -n "$FORWARD_SPEC" ]; then
        local ok=0 bad=0 p
        parse_forward_spec "$FORWARD_SPEC"
        for p in "${FW_PORTS[@]}"; do
            if wait_for_port "$p" 5; then ok=$((ok + 1)); else bad=$((bad + 1)); fi
        done
        [ "$bad" -gt 0 ] && print_warning "${bad} port(s) are not listening yet - check: journalctl -u ${svc} -n 40"
        [ "$ok" -gt 0 ] && print_success "${ok} forwarded port(s) listening"
    fi

    state_set "$svc" \
        "ROLE=client" \
        "PROFILE=${P_ID}" \
        "SCHEME=${P_SCHEME}" \
        "PORT=${TUNNEL_PORT}" \
        "PASSWORD=${PASSWORD}" \
        "USER=${TUNNEL_USER:-gost}" \
        "HOSTS=$(IFS=','; echo "${REMOTE_HOSTS[*]}")" \
        "CLASS=${P_CLASS}" \
        "KCP_MODE=${P_KCP_MODE}" \
        "KCP_CRYPT=${P_KCP_CRYPT}" \
        "KCP_MTU=${P_MTU}" \
        "OBFS4_CERT=${OBFS4_CLIENT_CERT}" \
        "FORWARD_SPEC=${FORWARD_SPEC}" \
        "LOCAL_PROXY_PORT=${LOCAL_PROXY_PORT:-}" \
        "PROXY_BIND=${PROXY_BIND:-}" \
        "PROXY_AUTH=${PROXY_AUTH:-}" \
        "TLS_VERIFY=${P_TLS_VERIFY}" \
        "HOST_HEADER=${CLIENT_HOST_HEADER:-}" \
        "CREATED=$(date '+%Y-%m-%d %H:%M:%S')"

    log_msg "client tunnel created: ${svc} profile=${P_ID} port=${TUNNEL_PORT}"

    echo ""
    hr
    echo -e "${WHITE}              CLIENT TUNNEL READY${NC}"
    hr
    echo -e "${WHITE}Service:${NC}   ${svc}"
    echo -e "${WHITE}Profile:${NC}   ${P_LABEL}  (${P_SCHEME})"
    echo -e "${WHITE}Remote:${NC}    ${REMOTE_HOSTS[*]}:${TUNNEL_PORT}"
    if [ "$P_MODE" = "proxy" ] || [ -z "$FORWARD_SPEC" ]; then
        echo -e "${WHITE}SOCKS5:${NC}    127.0.0.1:${LOCAL_PROXY_PORT:-1080}  ${DIM}(fallback: no forward port was set)${NC}"
    else
        parse_forward_spec "$FORWARD_SPEC"
        local i
        for i in "${!FW_PORTS[@]}"; do
            echo -e "${WHITE}Forward:${NC}   ＊:${FW_PORTS[$i]}/${FW_PROTOS[$i]}  ->  ${FW_TARGETS[$i]}"
        done
    fi
    hr
    echo -e "${DIM}Live log: journalctl -u ${svc} -f${NC}"
    register_watchdog_for "$svc"
    pause
}

# ==============================================================================
#  WATCHDOG  (systemd timer, failure counter + back-off, no restart storms)
# ==============================================================================
install_watchdog() {
    mkdir -p "$LOG_DIR" /var/lib/gost-watchdog

    cat >"$WATCHDOG_PATH" <<'WEOF'
#!/bin/bash
# gost-watchdog - health checker for gost tunnel units
# Called by gost-watchdog.timer once a minute.
#  * restarts a unit only after $MAX_FAILS consecutive failed checks
#  * never restarts the same unit more often than $COOLDOWN seconds
#  * caps restarts per unit at $MAX_PER_HOUR per hour
#  * TCP transports are probed at most every $PROBE_EVERY runs (low log noise)
STATE_DIR="/etc/gost/tunnels"
RUN_DIR="/var/lib/gost-watchdog"
LOG="/var/log/gost/watchdog.log"
MAX_FAILS=3
COOLDOWN=300
MAX_PER_HOUR=4
PROBE_EVERY=5

mkdir -p "$RUN_DIR" "$(dirname "$LOG")"

log() { printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >>"$LOG"; }

trim_log() { # keep the watchdog log below ~512KB
    [ -f "$LOG" ] || return 0
    local sz
    sz=$(wc -c <"$LOG" 2>/dev/null || echo 0)
    if [ "$sz" -gt 524288 ]; then
        tail -n 2000 "$LOG" >"$LOG.tmp" 2>/dev/null && mv "$LOG.tmp" "$LOG"
    fi
}

now() { date +%s; }

file_val() { grep -m1 "^$2=" "$1" 2>/dev/null | cut -d= -f2-; }

restart_allowed() { # $1 = svc
    local last_file="$RUN_DIR/$1.last" hour_file="$RUN_DIR/$1.hour" last=0 count=0 t
    t=$(now)
    [ -f "$last_file" ] && last=$(cat "$last_file" 2>/dev/null || echo 0)
    if [ $((t - last)) -lt $COOLDOWN ]; then
        log "$1: restart skipped (cooldown $(((COOLDOWN - (t - last))))s left)"
        return 1
    fi
    if [ -f "$hour_file" ]; then
        set -- $(cat "$hour_file" 2>/dev/null)
        count=${1:-0}; local hstart=${2:-0}
        if [ $((t - hstart)) -lt 3600 ] && [ "$count" -ge "$MAX_PER_HOUR" ]; then
            log "$1: restart skipped (rate limit $count/h)"
            return 1
        fi
        if [ $((t - hstart)) -ge 3600 ]; then echo "0 $t" >"$hour_file"; fi
    else
        echo "0 $t" >"$hour_file"
    fi
    return 0
}

mark_restart() { # $1 = svc
    local hour_file="$RUN_DIR/$1.hour" count hstart t
    t=$(now)
    echo "$t" >"$RUN_DIR/$1.last"
    count=0; hstart="$t"
    if [ -f "$hour_file" ]; then
        set -- $(cat "$hour_file" 2>/dev/null)
        count=${1:-0}; hstart=${2:-$t}
    fi
    echo "$((count + 1)) $hstart" >"$hour_file"
}

tcp_probe() { # $1 = host, $2 = port -> 0 if TCP connect works
    local host="$1" port="$2"
    if command -v curl >/dev/null 2>&1; then
        curl -s --connect-timeout 4 --max-time 5 "telnet://${host}:${port}" </dev/null >/dev/null 2>&1 && return 0
    fi
    if command -v nc >/dev/null 2>&1; then
        nc -z -w 4 "$host" "$port" >/dev/null 2>&1 && return 0
    fi
    case "$host" in
        *:*) return 1 ;;                                  # IPv6: curl/nc only
        *) timeout 5 bash -c "exec 3<>/dev/tcp/$host/$port" >/dev/null 2>&1 && return 0 ;;
    esac
    return 1
}

check_unit() { # $1 = svc, $2 = state file
    local svc="$1" state="$2"
    local role port hosts class probe_enabled wd
    role=$(file_val "$state" ROLE)
    port=$(file_val "$state" PORT)
    hosts=$(file_val "$state" HOSTS)
    class=$(file_val "$state" CLASS)
    wd=$(file_val "$state" WATCHDOG)

    [ "$wd" = "off" ] && return 0
    systemctl list-unit-files --no-legend --no-pager 2>/dev/null | grep -q "^${svc}.service" || return 0

    local fail_file="$RUN_DIR/$svc.fail" counter=0
    [ -f "$fail_file" ] && counter=$(cat "$fail_file" 2>/dev/null || echo 0)

    if ! systemctl is-active --quiet "$svc"; then
        counter=$((counter + 1))
        echo "$counter" >"$fail_file"
        log "$svc: not active (fail $counter/$MAX_FAILS)"
        if [ "$counter" -ge "$MAX_FAILS" ] && restart_allowed "$svc"; then
            systemctl restart "$svc" >/dev/null 2>&1
            mark_restart "$svc"
            echo 0 >"$fail_file"
            log "$svc: restarted (inactive)"
        fi
        return 0
    fi

    # service active: only probe link health for TCP transports, and only
    # every PROBE_EVERY-th run so an idle tunnel is never restarted.
    if [ "$class" = "tcp" ] && [ -n "$hosts" ] && [ -n "$port" ]; then
        local tick_file="$RUN_DIR/$svc.tick" tick=0
        [ -f "$tick_file" ] && tick=$(cat "$tick_file" 2>/dev/null || echo 0)
        tick=$(( (tick + 1) % PROBE_EVERY ))
        echo "$tick" >"$tick_file"
        [ "$tick" -ne 0 ] && return 0

        local first_host="${hosts%%,*}"
        first_host="${first_host#[}"
        first_host="${first_host%]}"
        if tcp_probe "$first_host" "$port"; then
            echo 0 >"$fail_file"
        else
            counter=$((counter + 1))
            echo "$counter" >"$fail_file"
            log "$svc: link probe failed for ${first_host}:${port} (fail $counter/$MAX_FAILS)"
            if [ "$counter" -ge "$MAX_FAILS" ] && restart_allowed "$svc"; then
                systemctl restart "$svc" >/dev/null 2>&1
                mark_restart "$svc"
                echo 0 >"$fail_file"
                log "$svc: restarted (unreachable remote)"
            fi
        fi
    fi
    return 0
}

trim_log

shopt -s nullglob
for f in "$STATE_DIR"/*.env; do
    svc=$(basename "$f" .env)
    check_unit "$svc" "$f"
done
exit 0
WEOF
    chmod 0755 "$WATCHDOG_PATH"

    cat >"${UNIT_DIR}/${WATCHDOG_UNIT}" <<EOF
[Unit]
Description=GOST tunnel watchdog (health probe + controlled restart)
Documentation=https://github.com/behzadea12/Gost-Tunnel-Manager
After=network-online.target

[Service]
Type=oneshot
ExecStart=${WATCHDOG_PATH}
Nice=10
IOSchedulingClass=idle
EOF

    cat >"${UNIT_DIR}/${WATCHDOG_TIMER}" <<EOF
[Unit]
Description=Run the GOST tunnel watchdog every minute

[Timer]
OnBootSec=90s
OnUnitActiveSec=60s
AccuracySec=10s
RandomizedDelaySec=15s
Unit=${WATCHDOG_UNIT}.service

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    print_success "Watchdog installed (${WATCHDOG_TIMER})"
}

enable_watchdog_timer() {
    systemctl daemon-reload
    systemctl enable --now "$WATCHDOG_TIMER" >/dev/null 2>&1 && \
        print_success "Watchdog timer enabled" || print_warning "Could not enable the watchdog timer"
}

disable_watchdog_timer() {
    systemctl disable --now "$WATCHDOG_TIMER" >/dev/null 2>&1
    systemctl stop "$WATCHDOG_UNIT" >/dev/null 2>&1
    print_success "Watchdog timer disabled"
}

watchdog_status() {
    title "Watchdog"
    if systemctl is-enabled --quiet "$WATCHDOG_TIMER" 2>/dev/null; then
        echo -e "${WHITE}Timer:${NC}  ${GREEN}enabled${NC} ($(systemctl is-active "$WATCHDOG_TIMER" 2>/dev/null))"
    else
        echo -e "${WHITE}Timer:${NC}  ${YELLOW}disabled${NC}"
    fi
    echo -e "${WHITE}Next run:${NC} $(systemctl list-timers "$WATCHDOG_TIMER" --no-pager 2>/dev/null | awk 'NR==2 {print $1, $2}')"
    echo -e "${WHITE}Log:${NC}     $WATCHDOG_LOG"
    echo ""
    if [ -f "$WATCHDOG_LOG" ]; then
        tail -n 12 "$WATCHDOG_LOG"
    else
        echo -e "${DIM}(no events yet)${NC}"
    fi
    echo ""
    echo -e "${WHITE}[1]${NC} Enable   ${WHITE}[2]${NC} Disable   ${WHITE}[3]${NC} Run now   ${WHITE}[4]${NC} Clear log"
    echo -e "${WHITE}[0]${NC} Back"
    ask_choice "Select" "0 1 2 3 4" "0"
    case "$ANSWER" in
        1) enable_watchdog_timer; pause ;;
        2) disable_watchdog_timer; pause ;;
        3) [ -x "$WATCHDOG_PATH" ] && { "$WATCHDOG_PATH"; print_success "Check finished"; tail -n 5 "$WATCHDOG_LOG" 2>/dev/null; }; pause ;;
        4) : >"$WATCHDOG_LOG"; print_success "Log cleared"; pause ;;
        *) return ;;
    esac
}

# make sure the watchdog exists and is armed for a newly created tunnel
register_watchdog_for() {
    local svc="$1"
    [ -x "$WATCHDOG_PATH" ] || install_watchdog
    state_set "$svc" "WATCHDOG=on"
    systemctl is-enabled --quiet "$WATCHDOG_TIMER" 2>/dev/null || enable_watchdog_timer
    return 0
}

# ==============================================================================
#  CONFIG / DETAILS VIEW
# ==============================================================================
show_tunnel_config() {
    local svc="$1"
    title "Config - ${svc}"
    local f
    f=$(state_file "$svc")
    if [ ! -f "$f" ]; then
        print_warning "No metadata for ${svc} (created by an older version?)"
        echo -e "${DIM}Unit file:${NC}"
        cat "${UNIT_DIR}/${svc}.service" 2>/dev/null | sed -n '/ExecStart/p'
        pause
        return
    fi
    local role profile scheme port hosts klass fw obfs domain proxy
    role=$(state_get "$svc" ROLE)
    profile=$(state_get "$svc" PROFILE)
    scheme=$(state_get "$svc" SCHEME)
    port=$(state_get "$svc" PORT)
    hosts=$(state_get "$svc" HOSTS)
    klass=$(state_get "$svc" CLASS)
    fw=$(state_get "$svc" FORWARD_SPEC)
    obfs=$(state_get "$svc" OBFS4_CERT)
    domain=$(state_get "$svc" CERT_DOMAIN)
    proxy=$(state_get "$svc" LOCAL_PROXY_PORT)

    echo -e "${WHITE}Role:${NC}      ${role}"
    echo -e "${WHITE}Profile:${NC}   ${profile}  (${scheme}, ${klass})"
    echo -e "${WHITE}Port:${NC}      ${port}"
    echo -e "${WHITE}Addresses:${NC} ${hosts}"
    echo -e "${WHITE}User:${NC}      $(state_get "$svc" USER gost)"
    echo -e "${WHITE}Password:${NC}  $(state_get "$svc" PASSWORD)"
    [ -n "$domain" ] && echo -e "${WHITE}Cert/SNI:${NC}  ${domain}"
    [ -n "$obfs" ] && echo -e "${WHITE}obfs4 cert:${NC} ${obfs}"
    [ -n "$proxy" ] && echo -e "${WHITE}SOCKS5 port:${NC} ${proxy} $(state_get "$svc" PROXY_BIND) $( [ -n "$(state_get "$svc" PROXY_AUTH)" ] && echo "auth: $(state_get "$svc" PROXY_AUTH)")"
    if [ -n "$fw" ]; then
        parse_forward_spec "$fw"
        local i
        echo -e "${WHITE}Forwarding:${NC}"
        for i in "${!FW_PORTS[@]}"; do
            echo -e "   ${FW_PORTS[$i]}/${FW_PROTOS[$i]} -> ${FW_TARGETS[$i]}"
        done
    fi
    echo ""
    echo -e "${WHITE}ExecStart:${NC}"
    grep -m1 '^ExecStart=' "${UNIT_DIR}/${svc}.service" 2>/dev/null | sed 's/^ExecStart=//' | tr -d '"'
    if [ "$role" = "server" ]; then
        # refresh obfs4 cert if it is missing
        if [ -z "$obfs" ] && grep -q obfs "${UNIT_DIR}/${svc}.service" 2>/dev/null; then
            obfs=$(capture_obfs4_cert "$svc")
            [ -n "$obfs" ] && state_set "$svc" "OBFS4_CERT=${obfs}"
        fi
        print_token_block "$svc"
    fi
    pause
}

# ==============================================================================
#  TUNNEL MANAGEMENT
# ==============================================================================
manage_tunnels() {
    while true; do
        show_banner
        title "TUNNEL MANAGEMENT"
        local -a services=()
        mapfile -t services < <(list_tunnel_units)
        if [ "${#services[@]}" -eq 0 ]; then
            print_warning "No gost tunnels found"
            pause
            return
        fi
        local i=1 svc status role
        declare -A smap=()
        for svc in "${services[@]}"; do
            svc="${svc%.service}"
            smap[$i]="$svc"
            role=$(state_get "$svc" ROLE "?")
            if service_active "$svc"; then
                printf "  \033[0;32m●\033[0m ${WHITE}[%d]${NC} %-40s ${DIM}%s${NC}\n" "$i" "$svc" "$role"
            else
                printf "  \033[0;31m✗\033[0m ${WHITE}[%d]${NC} %-40s ${DIM}%s${NC}\n" "$i" "$svc" "$role"
            fi
            i=$((i + 1))
        done
        echo ""
        echo -e "  ${WHITE}[0]${NC} Back to main menu"
        ask_choice "Select tunnel" "$(seq -s' ' 0 $((i - 1)))" "0"
        [ "$ANSWER" = "0" ] && return
        manage_single_tunnel "${smap[$ANSWER]}"
    done
}

manage_single_tunnel() {
    local svc="$1"
    while true; do
        show_banner
        title "TUNNEL: ${svc}"
        local status enabled pid created
        status=$(systemctl is-active "$svc" 2>/dev/null)
        enabled=$(systemctl is-enabled "$svc" 2>/dev/null)
        pid=$(systemctl show -p MainPID --value "$svc" 2>/dev/null)
        created=$(state_get "$svc" CREATED "-")

        if [ "$status" = "active" ]; then
            echo -e "${WHITE}Status:${NC}   ${GREEN}active${NC} (pid ${pid:-?})"
        else
            echo -e "${WHITE}Status:${NC}   ${RED}${status}${NC}"
        fi
        echo -e "${WHITE}Autostart:${NC} ${enabled}"
        echo -e "${WHITE}Created:${NC}  ${created}"
        if [ -n "$pid" ] && [ "$pid" != "0" ] && [ -r "/proc/${pid}/status" ]; then
            echo -e "${WHITE}Memory:${NC}   $(awk '/VmRSS/ {printf "%d MB", $2/1024}' "/proc/${pid}/status" 2>/dev/null)"
            echo -e "${WHITE}CPU time:${NC} $(awk '{print int($14+$15)/100" s"}' "/proc/${pid}/stat" 2>/dev/null)"
            echo -e "${WHITE}Sockets:${NC}  $(ls -l "/proc/${pid}/fd" 2>/dev/null | grep -c socket) fds"
        fi
        echo ""
        echo -e "${WHITE}[1]${NC} Start            ${WHITE}[2]${NC} Stop             ${WHITE}[3]${NC} Restart"
        echo -e "${WHITE}[4]${NC} Live logs        ${WHITE}[5]${NC} Last 50 lines    ${WHITE}[6]${NC} Edit unit"
        echo -e "${WHITE}[7]${NC} Show config      ${WHITE}[8]${NC} Autostart on/off ${WHITE}[9]${NC} Watchdog on/off"
        echo -e "${WHITE}[10]${NC} Latency/link test ${WHITE}[11]${NC} Change forward ports ${WHITE}[12]${NC} Remove tunnel"
        echo -e "${WHITE}[0]${NC} Back"
        ask_choice "Select action" "0 1 2 3 4 5 6 7 8 9 10 11 12" "0"
        case "$ANSWER" in
            0) return ;;
            1) systemctl start "$svc" && print_success "Started"; sleep 1 ;;
            2) systemctl stop "$svc" && print_success "Stopped"; sleep 1 ;;
            3) systemctl restart "$svc" && print_success "Restarted"; sleep 1 ;;
            4) print_info "Ctrl+C to exit"; sleep 1; journalctl -u "$svc" -f ;;
            5) journalctl -u "$svc" -n 50 --no-pager; pause ;;
            6) nano "${UNIT_DIR}/${svc}.service"; systemctl daemon-reload; print_success "Unit updated (restart to apply)"; pause ;;
            7) show_tunnel_config "$svc" ;;
            8) if service_enabled "$svc"; then systemctl disable "$svc" >/dev/null 2>&1; print_success "Autostart disabled"; else systemctl enable "$svc" >/dev/null 2>&1; print_success "Autostart enabled"; fi; sleep 1 ;;
            9) local wd; wd=$(state_get "$svc" WATCHDOG "on"); if [ "$wd" = "on" ]; then state_set "$svc" "WATCHDOG=off"; print_success "Watchdog disabled for this tunnel"; else state_set "$svc" "WATCHDOG=on"; register_watchdog_for "$svc" >/dev/null; print_success "Watchdog enabled for this tunnel"; fi; sleep 1 ;;
            10) tunnel_link_test "$svc" ;;
            11) edit_client_forwards "$svc" ;;
            12) remove_tunnel "$svc" && return ;;
        esac
    done
}

tunnel_link_test() {
    local svc="$1" hosts port klass h
    hosts=$(state_get "$svc" HOSTS)
    port=$(state_get "$svc" PORT)
    klass=$(state_get "$svc" CLASS)
    title "Link test - ${svc}"
    if [ -z "$hosts" ] || [ -z "$port" ]; then
        print_warning "No remote address stored"
        pause
        return
    fi
    for h in ${hosts//,/ }; do
        h="${h#[}"; h="${h%]}"
        echo -e "${WHITE}Target:${NC} ${h}:${port} (${klass})"
        if command -v ping >/dev/null 2>&1; then
            case "$h" in
                *:*) ping -6 -c 3 -W 2 "$h" 2>/dev/null | tail -2 ;;
                *)   ping -4 -c 3 -W 2 "$h" 2>/dev/null | tail -2 ;;
            esac
        fi
        if [ "$klass" = "tcp" ]; then
            local t
            t=$(curl -s -o /dev/null -w '%{time_connect}' --connect-timeout 5 "telnet://${h}:${port}" </dev/null 2>/dev/null)
            [ -n "$t" ] && echo -e "${WHITE}TCP connect:${NC} ${t}s" || echo -e "${RED}TCP connect failed${NC}"
        else
            echo -e "${DIM}UDP transport - no TCP probe possible; check the client/target side.${NC}"
        fi
        echo ""
    done
    echo -e "${WHITE}Active sockets of the service:${NC}"
    ss -tnp 2>/dev/null | grep -c "gost" | xargs -I{} echo "  {} tcp sockets"
    pause
}

edit_client_forwards() {
    local svc="$1" role
    role=$(state_get "$svc" ROLE)
    if [ "$role" != "client" ]; then
        print_warning "Only client tunnels forward ports"
        pause
        return
    fi
    title "Change forward ports - ${svc}"
    echo -e "${DIM}Current: $(state_get "$svc" FORWARD_SPEC "-")${NC}"
    collect_forward_ports
    state_set "$svc" "FORWARD_SPEC=${FORWARD_SPEC}"

    # rebuild the unit from stored metadata
    if ! state_load "$svc"; then
        print_error "State missing"
        pause
        return
    fi
    profile_load "$PROFILE" || { print_error "Unknown profile $PROFILE"; pause; return; }
    PASSWORD="$(state_get "$svc" PASSWORD)"
    TUNNEL_PORT="$(state_get "$svc" PORT)"
    P_KCP_MODE="$(state_get "$svc" KCP_MODE)"
    P_KCP_CRYPT="$(state_get "$svc" KCP_CRYPT)"
    P_MTU="$(state_get "$svc" KCP_MTU)"
    OBFS4_CLIENT_CERT="$(state_get "$svc" OBFS4_CERT)"
    REMOTE_HOSTS=()
    local h
    IFS=',' read -ra __r <<<"$(state_get "$svc" HOSTS)"
    for h in "${__r[@]}"; do REMOTE_HOSTS+=("$h"); done
    FW_PORTS=(); FW_PROTOS=(); FW_TARGETS=()
    if [ "${P_MODE:-forward}" != "proxy" ] && [ -n "${FORWARD_SPEC:-}" ]; then
        parse_forward_spec "$FORWARD_SPEC"
    fi
    CLIENT_HOST_HEADER="$(state_get "$svc" HOST_HEADER)"
    P_TLS_VERIFY="$(state_get "$svc" TLS_VERIFY false)"
    KCP_CFG_FILE=""
    if [[ "$P_SCHEME" == *+kcp* ]]; then
        KCP_CFG_FILE="${KCP_DIR}/${svc}.json"
        write_kcp_config "$KCP_CFG_FILE" "$PASSWORD" "$P_KCP_MODE" "$P_KCP_CRYPT" "$P_MTU" "$P_FAKE_TCP" >/dev/null
    fi
    CLIENT_NODE=$(build_client_node)
    local -a cargs=()
    mapfile -t cargs < <(build_client_args)
    write_unit "$svc" "Gost Client - ${P_LABEL} to ${REMOTE_HOSTS[0]}:${TUNNEL_PORT}" "gost-client" "${cargs[@]}"
    restart_unit "$svc" && print_success "Tunnel updated and restarted"
    pause
}

remove_tunnel() {
    local svc="$1" confirm
    print_warning "This deletes ${svc} + its metadata"
    if ! ask_yn "Confirm removal of ${svc}?" n; then return 1; fi

    local fw port proto
    fw=$(state_get "$svc" FORWARD_SPEC)
    if [ -n "$fw" ]; then
        parse_forward_spec "$fw"
        local i
        for i in "${!FW_PORTS[@]}"; do
            firewall_close "${FW_PORTS[$i]}" "${FW_PROTOS[$i]}"
        done
    fi
    port=$(state_get "$svc" PORT)
    if [ "$(state_get "$svc" ROLE)" = "server" ] && [ -n "$port" ]; then
        firewall_close "$port" "$(state_get "$svc" CLASS)"
    fi

    systemctl stop "$svc" >/dev/null 2>&1
    systemctl disable "$svc" >/dev/null 2>&1
    rm -f "${UNIT_DIR}/${svc}.service"
    systemctl daemon-reload
    rm -f "${KCP_DIR}/${svc}.json" 2>/dev/null
    state_remove "$svc"
    rm -f "/var/lib/gost-watchdog/${svc}".* 2>/dev/null
    log_msg "tunnel removed: ${svc}"
    print_success "Removed ${svc}"
    sleep 1
    return 0
}

# ==============================================================================
#  LOGS MENU
# ==============================================================================
view_logs_menu() {
    show_banner
    title "LOGS"
    local -a services=()
    mapfile -t services < <(list_tunnel_units)
    if [ "${#services[@]}" -eq 0 ]; then
        print_warning "No tunnels"
        pause
        return
    fi
    local i=1 svc
    declare -A lmap=()
    for svc in "${services[@]}"; do
        svc="${svc%.service}"
        lmap[$i]="$svc"
        echo -e "  ${WHITE}[$i]${NC} ${svc}"
        i=$((i + 1))
    done
    echo -e "  ${WHITE}[m]${NC} manager log"
    echo -e "  ${WHITE}[w]${NC} watchdog log"
    echo -e "  ${WHITE}[0]${NC} back"
    ask_choice "Select" "0 $(seq -s' ' 1 $((i - 1))) m w" "0"
    [ "$ANSWER" = "0" ] && return
    case "$ANSWER" in
        m) less -R +G "$MANAGER_LOG" 2>/dev/null || cat "$MANAGER_LOG" 2>/dev/null; pause; return ;;
        w) cat "$WATCHDOG_LOG" 2>/dev/null | tail -n 60; pause; return ;;
    esac
    svc="${lmap[$ANSWER]}"
    echo ""
    echo -e "  ${WHITE}[1]${NC} live (follow)   ${WHITE}[2]${NC} last 100   ${WHITE}[3]${NC} errors only"
    ask_choice "Select" "1 2 3" "1"
    case "$ANSWER" in
        1) journalctl -u "$svc" -f ;;
        2) journalctl -u "$svc" -n 100 --no-pager | less -R ;;
        3) journalctl -u "$svc" -n 200 --no-pager | grep -iE 'error|fail|warn|refus|timeout' | less -R ;;
    esac
}

# ==============================================================================
#  SYSTEM INFO
# ==============================================================================
show_system_info() {
    show_banner
    title "SYSTEM INFORMATION"
    local pub4 pub6 st
    pub4=$(detect_public_ip 4)
    pub6=$(detect_public_ip 6)
    st=$(network_tuning_status)

    echo -e "${WHITE}Hostname:${NC}    $(hostname)"
    echo -e "${WHITE}OS:${NC}          $( [ -f /etc/os-release ] && . /etc/os-release && echo "$PRETTY_NAME" || uname -s)"
    echo -e "${WHITE}Kernel:${NC}      $(uname -r) ($(uname -m))"
    echo -e "${WHITE}Uptime:${NC}      $(uptime -p 2>/dev/null | sed 's/^up //')"
    echo -e "${WHITE}Load:${NC}        $(cut -d' ' -f1-3 /proc/loadavg)"
    echo -e "${WHITE}Memory:${NC}      $(free -h 2>/dev/null | awk '/^Mem:/ {print $3" / "$2}')"
    echo -e "${WHITE}Disk:${NC}        $(df -h / 2>/dev/null | awk 'NR==2 {print $3" / "$2" ("$5")"}')"
    echo -e "${WHITE}IPv4:${NC}        ${pub4:-none}"
    echo -e "${WHITE}IPv6:${NC}        ${pub6:-none}  $(ipv6_available && echo "(enabled)" || echo "(disabled)")"
    echo -e "${WHITE}TCP CC:${NC}      ${st%%|*} $( [ "${st%%|*}" = "bbr" ] && echo -e "${GREEN}✓${NC}" || echo -e "${YELLOW}(run network tuning)${NC}")"
    echo -e "${WHITE}qdisc:${NC}       $(echo "$st" | cut -d'|' -f2)"
    echo -e "${WHITE}GOST:${NC}        $( [ -x "$BIN_PATH" ] && "$BIN_PATH" -V 2>&1 | head -1 || echo "not installed")"
    echo -e "${WHITE}Manager:${NC}     v${SCRIPT_VERSION}"
    echo ""
    local total=0 active=0 svc
    while read -r svc; do
        [ -z "$svc" ] && continue
        total=$((total + 1))
        service_active "${svc%.service}" && active=$((active + 1))
    done < <(list_tunnel_units)
    echo -e "${WHITE}Tunnels:${NC}     ${active} active / ${total} total"
    echo -e "${WHITE}Watchdog:${NC}    $(systemctl is-enabled --quiet "$WATCHDOG_TIMER" 2>/dev/null && echo enabled || echo disabled)"
    pause
}

# ==============================================================================
#  BANNER / MAIN MENU / MAINTENANCE
# ==============================================================================
show_banner() {
    clear 2>/dev/null
    echo -e "${MAGENTA}"
    cat <<'ASCII'
   ____ _____  ____ _____     __  __    _    _   _    _    ____ _____ ____
  / ___/ __  \/ ___|_   _|   |  \/  |  / \  | \ | |  / \  / ___| ____|  _ \
 | |  _| | | \___ \ | |_____| |\/| | / _ \ |  \| | / _ \| |  _|  _| | |_) |
 | |_| | |_| |___) || |_____| |  | |/ ___ \| |\  |/ ___ \ |_| | |___|  _ <
  \____|____/|____/ |_|     |_|  |_/_/   \_\_| \_/_/   \_\____|_____|_| \_\
ASCII
    echo -e "${NC}"
    echo -e "        ${WHITE}Encrypted Tunnel Manager - Performance Edition${NC}"
    echo -e "        ${DIM}version ${SCRIPT_VERSION}   (based on Gost-Manager 1.3.0 by behzadea12)${NC}"
    echo -e "        ${DIM}IPv4 + IPv6 + domain | KCP tuned | BBR | smart watchdog${NC}"
    echo ""
}

main_menu() {
    while true; do
        show_banner
        if [ "$(network_tuning_status | cut -d'|' -f1)" != "bbr" ]; then
            echo -e "  ${YELLOW}[!] BBR is not active - [7] Network tuning improves speed a lot${NC}"
            echo ""
        fi
        echo -e "  ${WHITE}[1]${NC} Configure CLIENT tunnel   ${DIM}(Iran)${NC}"
        echo -e "  ${WHITE}[2]${NC} Configure SERVER tunnel   ${DIM}(Kharej / foreign)${NC}"
        echo -e "  ${WHITE}[3]${NC} Manage tunnels            ${DIM}(start/stop/logs/edit/remove)${NC}"
        echo -e "  ${WHITE}[4]${NC} Logs                      ${DIM}(live/history/watchdog)${NC}"
        echo -e "  ${WHITE}[5]${NC} Show system information"
        echo -e "  ${WHITE}[6]${NC} Watchdog settings"
        echo -e "  ${WHITE}[7]${NC} Network tuning            ${DIM}(BBR, buffers, IPv6)${NC}"
        echo -e "  ${WHITE}[8]${NC} Maintenance               ${DIM}(update gost / uninstall)${NC}"
        echo -e "  ${WHITE}[0]${NC} Exit"
        echo ""
        ask_choice "Select option" "0 1 2 3 4 5 6 7 8" "1"
        case "$ANSWER" in
            1) setup_client ;;
            2) setup_server ;;
            3) manage_tunnels ;;
            4) view_logs_menu ;;
            5) show_system_info ;;
            6) watchdog_status ;;
            7) show_network_tuning ;;
            8) maintenance_menu ;;
            0) print_success "Bye"; exit 0 ;;
        esac
    done
}

maintenance_menu() {
    show_banner
    title "MAINTENANCE"
    echo -e "  ${WHITE}[1]${NC} Reinstall / update the GOST binary (v${GOST_VERSION})"
    echo -e "  ${WHITE}[2]${NC} Re-install this manager to ${MANAGER_PATH}"
    echo -e "  ${WHITE}[3]${NC} Re-apply network tuning"
    echo -e "  ${WHITE}[4]${NC} List all tunnel units (raw systemctl view)"
    echo -e "  ${WHITE}[5]${NC} Uninstall everything"
    echo -e "  ${WHITE}[0]${NC} Back"
    ask_choice "Select" "0 1 2 3 4 5" "0"
    case "$ANSWER" in
        1) install_gost_binary; pause ;;
        2) install_self force; pause ;;
        3) apply_network_tuning; pause ;;
        4) systemctl list-units --all --no-pager --plain | grep -E 'gost' || true; pause ;;
        5) uninstall_all ;;
        *) return ;;
    esac
}

uninstall_all() {
    print_warning "This removes the manager, watchdog and every gost tunnel."
    if ! ask_yn "Are you sure?" n; then return; fi
    local svc
    while read -r svc; do
        [ -z "$svc" ] && continue
        svc="${svc%.service}"
        systemctl stop "$svc" >/dev/null 2>&1
        systemctl disable "$svc" >/dev/null 2>&1
        rm -f "${UNIT_DIR}/${svc}.service"
    done < <(list_tunnel_units)
    systemctl disable --now "$WATCHDOG_TIMER" >/dev/null 2>&1
    rm -f "${UNIT_DIR}/${WATCHDOG_UNIT}" "${UNIT_DIR}/${WATCHDOG_TIMER}" "$WATCHDOG_PATH"
    systemctl daemon-reload
    rm -rf "$KCP_DIR" "$STATE_DIR" /var/lib/gost-watchdog
    rm -f "$MANAGER_PATH"
    if ask_yn "Also remove the tuning file and the gost binary?" n; then
        rm -f "$SYSCTL_FILE" "$LIMITS_FILE" "$BIN_PATH"
        sysctl --system >/dev/null 2>&1
    fi
    print_success "Uninstalled. Tunnels definitions removed, exit now."
    exit 0
}

# ==============================================================================
#  SELF INSTALL
# ==============================================================================
install_self() {
    local force="${1:-}"
    if [ -z "$force" ] && [ "$(readlink -f "$0" 2>/dev/null)" = "$MANAGER_PATH" ]; then
        return 0
    fi

    local tmp
    tmp=$(mktemp)
    local installed=""

    # strategy 1: we were started from a real file (bash ./Gost-Manager.sh)
    if [ -f "$0" ] && [ -r "$0" ]; then
        if cat "$0" >"$tmp" 2>/dev/null && [ -s "$tmp" ]; then
            installed="local file"
        fi
    fi

    # strategy 2: started from a pipe / process substitution
    #   (bash <(curl ...) , curl ... | bash)  -> download ourselves again.
    #   Note: "cat /dev/fd/63" would only return the still-unread tail of the
    #   pipe, i.e. a truncated script, so copying $0 is not an option here.
    if [ -z "$installed" ]; then
        if command -v curl >/dev/null 2>&1 && curl -fsSL --retry 2 --connect-timeout 10 --max-time 120 \
            -o "$tmp" "$SELF_URL" 2>/dev/null && [ -s "$tmp" ]; then
            installed="download"
        fi
    fi

    # never install something that is not exactly this version of the manager
    # (e.g. the repo still hosts the old 1.x file, or SELF_URL points elsewhere)
    if [ -n "$installed" ]; then
        if ! grep -q "^readonly SCRIPT_VERSION=\"${SCRIPT_VERSION}\"" "$tmp" 2>/dev/null; then
            local found
            found=$(grep -m1 '^readonly SCRIPT_VERSION=' "$tmp" 2>/dev/null | cut -d'"' -f2)
            print_warning "Refusing to install a different version (${found:-unknown}) from:"
            print_warning "  ${SELF_URL}"
            print_info "Set the right URL:  GOST_MANAGER_SELF_URL=https://raw.../Gost-Manager.sh bash Gost-Manager.sh"
            installed=""
        fi
    fi

    if [ -n "$installed" ]; then
        if install -m 0755 "$tmp" "$MANAGER_PATH" 2>/dev/null; then
            print_success "Manager installed: ${MANAGER_PATH} (command: ${MANAGER_NAME}, from ${installed})"
        else
            print_warning "Could not write ${MANAGER_PATH}"
        fi
    else
        print_warning "Could not install the manager automatically."
        print_info "Run this once manually:"
        print_info "  curl -fsSL ${SELF_URL} -o ${MANAGER_PATH} && chmod +x ${MANAGER_PATH}"
    fi
    rm -f "$tmp"
}

# ==============================================================================
#  ENTRY POINT
# ==============================================================================
usage() {
    cat <<EOF
${MANAGER_NAME} ${SCRIPT_VERSION} - GOST tunnel manager (IPv4/IPv6/domain, tuned)

Usage: ${MANAGER_NAME} [option]

  (no option)        interactive menu
  --tune             apply kernel/network tuning (BBR, buffers) and exit
  --import <token>   create a client tunnel from a server token
  --list             list tunnels with their state
  --version          print version
  --help             this help

Files:
  ${CONFIG_DIR}            configuration, certificates, KCP configs
  ${STATE_DIR}    per-tunnel metadata (0600)
  ${LOG_DIR}              manager + watchdog logs
EOF
}

list_tunnels_cli() {
    local svc
    printf '%-42s %-10s %-8s %s\n' "SERVICE" "STATE" "ROLE" "PROFILE"
    while read -r svc; do
        [ -z "$svc" ] && continue
        svc="${svc%.service}"
        printf '%-42s %-10s %-8s %s\n' "$svc" "$(systemctl is-active "$svc" 2>/dev/null)" \
            "$(state_get "$svc" ROLE "-")" "$(state_get "$svc" PROFILE "-")"
    done < <(list_tunnel_units)
}

main() {
    local arg1="${1:-}"
    case "$arg1" in
        --help|-h) usage; exit 0 ;;
        --version|-v) echo "${MANAGER_NAME} ${SCRIPT_VERSION} (gost ${GOST_VERSION})"; exit 0 ;;
        --tune) check_root; apply_network_tuning; exit 0 ;;
        --list) check_root; list_tunnels_cli; exit 0 ;;
        --import)
            check_root
            PRE_TOKEN="${2:-}"
            [ -z "$PRE_TOKEN" ] && die "usage: ${MANAGER_NAME} --import <token>"
            ;;
    esac

    check_root
    has_systemd || die "systemd is required"
    setup_environment
    install_self
    [ -x "$WATCHDOG_PATH" ] || install_watchdog
    deploy_gost_binary || true

    if [ ! -f "$SYSCTL_FILE" ]; then
        echo ""
        print_info "Recommended kernel tuning is not installed yet (BBR + socket buffers)."
        print_info "It is the single biggest speed win on lossy Iran<->Kharej paths."
        if ask_yn "Apply it now?" y; then
            apply_network_tuning
        fi
    fi

    if [ -n "${PRE_TOKEN:-}" ]; then
        setup_client_from_token
    fi

    main_menu
}

main "$@"
