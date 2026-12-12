#!/usr/bin/env bash
# =============================================================================
#  Proxy Guard - transparent SOCKS5/HTTP routing through redsocks
#                + 24/7 liveness monitor with automatic failover
#
#  Version 2.0.0 - packaged for Debian/Kali as "proxy-guard"
#
#  Quick start
#    sudo proxy            interactive setup (primary + fallback), enable
#                          routing, start the background monitor
#    proxy monitor         live full-screen dashboard  (open a second tab)
#    proxy watch           one-line live ticker         (any tab, no root)
#    sudo proxy off        tear everything down
#
#  Other commands
#    proxy status          routing + monitor state, external IP
#    proxy stats           connection health and uptime statistics
#    proxy test            probe primary and fallback right now
#    proxy profiles        show saved endpoints (passwords masked)
#    proxy logs [-f]       failover / drop event log
#    sudo proxy stealth on|off   kill switch, IPv6 block, tunneled DNS
#    proxy leak            prove there are no DNS/UDP/IPv6 leaks
#    proxy version         print the version
#    sudo proxy service X  install|remove|status|restart the systemd unit
#
#  Connection states
#    CONNECTED      health probes are passing
#    UNSTABLE       a probe failed; waiting for the fail threshold
#    FAILOVER       the backup proxy is carrying traffic
#    DISCONNECTED   neither endpoint is usable
#    RECOVERED      the primary just came back (shown briefly)
#
#  Total stealth
#    DNS goes through the tunnel (DoT, else TCP/53), all direct UDP and ICMP
#    are dropped, IPv6 is blocked, and if the tunnel dies every new connection
#    fails closed instead of falling back to the real interface.
#
#  How the health check works
#    redsocks listens on 127.0.0.1:12345 as a *transparent* redirector; it is
#    not a SOCKS server, so `curl --socks5 127.0.0.1:12345` cannot work.
#    Instead each tick:
#      1. probes the *upstream* proxy directly (real SOCKS5 + credentials)
#      2. checks redsocks is actually running
#      3. checks the iptables REDIRECT rule is still installed
#    A profile is healthy only if all three pass.
#
#  This program is free software under the MIT license; see LICENSE.
# =============================================================================

set -uo pipefail

VERSION="2.0.0"

SELF="$(readlink -f "${BASH_SOURCE[0]}")"

CONF="${PROXY_CONF:-/etc/proxy-guard/redsocks.conf}"
PROFILES="${PROXY_PROFILES:-/etc/proxy-guard/profiles.conf}"
STATE_DIR="${PROXY_STATE_DIR:-/var/lib/proxy-monitor}"
STATUS_FILE="$STATE_DIR/status"
EVENT_LOG="$STATE_DIR/events.log"
STATS_FILE="$STATE_DIR/stats"
LOCK_FILE="$STATE_DIR/monitor.lock"
PID_FILE="$STATE_DIR/monitor.pid"
SERVICE_NAME="${PROXY_SERVICE_NAME:-proxy-guard}"
PACKAGED_UNIT="/lib/systemd/system/${SERVICE_NAME}.service"
[[ -f $PACKAGED_UNIT ]] || PACKAGED_UNIT="/usr/lib/systemd/system/${SERVICE_NAME}.service"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

LOCAL_PORT="${PROXY_LOCAL_PORT:-12345}"
CHAIN="${PROXY_CHAIN:-REDSOCKS}"

CHECK_INTERVAL="${PROXY_CHECK_INTERVAL:-3}"   # seconds between checks
FAIL_THRESHOLD="${PROXY_FAIL_THRESHOLD:-2}"   # consecutive fails before failover
RECOVER_INTERVAL="${PROXY_RECOVER_INTERVAL:-60}" # while on fallback, retry primary
PROBE_TIMEOUT="${PROXY_PROBE_TIMEOUT:-8}"
LOG_MAX_LINES="${PROXY_LOG_MAX_LINES:-2000}"
RECOVERED_HOLD="${PROXY_RECOVERED_HOLD:-10}"  # seconds RECOVERED stays on screen

PROBE_URL="${PROXY_PROBE_URL:-https://cp.cloudflare.com/generate_204}"
EXITIP_URL="${PROXY_EXITIP_URL:-https://api.ipify.org}"

# ---- total-stealth / leak control ------------------------------------------
STEALTH_MARKER="$STATE_DIR/stealth"
RESOLVED_DROPIN="/etc/systemd/resolved.conf.d/99-proxy-guard.conf"
DNSMASQ_CONF="/etc/dnsmasq.d/proxy-guard.conf"
DNSMASQ_PID="$STATE_DIR/dnsmasq.pid"
DNS_MODE="${PROXY_DNS_MODE:-auto}"        # auto | dot | tcp53 | off
DOT_SERVERS="${PROXY_DOT_SERVERS:-1.1.1.1#cloudflare-dns.com 9.9.9.9#dns.quad9.net}"
DNS53_SERVERS="${PROXY_DNS53_SERVERS:-1.1.1.1 9.9.9.9}"
KILLSWITCH="${PROXY_KILLSWITCH:-1}"       # 1 = drop all egress except proxy/LAN
ALLOW_LAN="${PROXY_ALLOW_LAN:-1}"         # 1 = let private-range traffic bypass
ALLOW_ICMP="${PROXY_ALLOW_ICMP:-0}"       # 1 = permit ping (leaks your real IP)
ALLOW_EST="${PROXY_ALLOW_ESTABLISHED:-0}" # 1 = let pre-existing TCP sessions survive
KS_FORWARD="${PROXY_KS_FORWARD:-1}"       # 1 = also filter container/VM egress
KS_CHAIN="PROXYGUARD_KS"
V6_CHAIN="PROXYGUARD6"
LAN_NETS="0.0.0.0/8 10.0.0.0/8 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4"
STEALTH_DNS_MODE=""
STEALTH_KS="1"
STEALTH_IPS="-"
STEALTH_LAN="$ALLOW_LAN"
STEALTH_ICMP="$ALLOW_ICMP"
STEALTH_EST="$ALLOW_EST"
STEALTH_FWD="$KS_FORWARD"

# ---------------------------------------------------------------- colors ----
if [[ -t 1 ]]; then
    C_RST=$'\e[0m'; C_DIM=$'\e[2m'; C_B=$'\e[1m'
    C_GRN=$'\e[38;5;46m'; C_YEL=$'\e[38;5;220m'; C_RED=$'\e[38;5;196m'
    C_CYN=$'\e[38;5;51m'; C_GRY=$'\e[38;5;245m'; C_MAG=$'\e[38;5;213m'
    C_BLU=$'\e[38;5;39m'
else
    C_RST=; C_DIM=; C_B=; C_GRN=; C_YEL=; C_RED=; C_CYN=; C_GRY=; C_MAG=; C_BLU=
fi

# ----------------------------------------------------------------- misc -----
die()  { printf 'error: %s\n' "$*" >&2; exit 1; }
info() { printf '%s\n' "$*"; }

need_root() {
    [[ ${PROXY_NO_SUDO:-0} == 1 ]] && return 0
    [[ ${EUID} -eq 0 ]] && return 0
    exec sudo -E "$SELF" "$@"
}

is_num() { [[ ${1:-} =~ ^[0-9]+$ ]]; }

fmt_dur() {
    local s=${1:-0}
    is_num "$s" || s=0
    (( s < 0 )) && s=0
    local d=$(( s / 86400 ))
    if (( d > 0 )); then
        printf '%dd %02dh %02dm %02ds' \
            "$d" $(((s%86400)/3600)) $(((s%3600)/60)) $((s%60))
    else
        printf '%02dh %02dm %02ds' \
            $(((s%86400)/3600)) $(((s%3600)/60)) $((s%60))
    fi
}

fmt_ms() {
    local t=${1:-}
    [[ $t =~ ^[0-9]+([.][0-9]+)?$ ]] || { printf '%s' '-'; return; }
    awk -v t="$t" 'BEGIN{printf "%d ms", t*1000}'
}

fmt_num() {  # thousands separators, locale independent
    local n=${1:-0}
    is_num "$n" || { printf '%s' "$n"; return; }
    printf '%s' "$n" | sed ':a;s/\B[0-9]\{3\}\>/,&/;ta'
}

fmt_age() {  # seconds -> "just now" / "7s ago" / "2m 4s ago"
    local s=${1:-0}
    is_num "$s" || { printf '%s' '-'; return; }
    (( s < 0 )) && s=0
    if (( s < 2 )); then
        printf 'just now'
    elif (( s < 60 )); then
        printf '%ss ago' "$s"
    else
        printf '%s ago' "$(fmt_dur "$s")"
    fi
}

# Public connection state shown to the user. The status file keeps the
# internal ACTIVE/RETRY/FAILOVER/DROPPED names for backwards compatibility.
display_label() {
    case ${1:-} in
        ACTIVE)   printf 'CONNECTED' ;;
        RETRY)    printf 'UNSTABLE' ;;
        FAILOVER) printf 'FAILOVER' ;;
        DROPPED)  printf 'DISCONNECTED' ;;
        *)        printf 'STOPPED' ;;
    esac
}

display_color() {
    case ${1:-} in
        CONNECTED|RECOVERED) printf '%s' "$C_GRN" ;;
        UNSTABLE)            printf '%s' "$C_YEL" ;;
        FAILOVER)            printf '%s' "$C_BLU" ;;
        DISCONNECTED)        printf '%s' "$C_RED" ;;
        *)                   printf '%s' "$C_GRY" ;;
    esac
}

# RECOVERED is a short-lived display state on top of ACTIVE so the user sees
# the switch-back without adding a sixth internal state machine state.
effective_display() {  # state recovered_until now
    local state=${1:-} until=${2:-0} now=${3:-0}
    if [[ $state == ACTIVE ]] && is_num "$until" && (( until > now )); then
        printf 'RECOVERED'
    else
        display_label "$state"
    fi
}

ensure_dirs() {
    mkdir -p "$STATE_DIR" 2>/dev/null || true
    chmod 755 "$STATE_DIR" 2>/dev/null || true
    mkdir -p "$(dirname "$CONF")" 2>/dev/null || true
    mkdir -p "$(dirname "$PROFILES")" 2>/dev/null || true
}

# escape for a redsocks "..." string inside an expanding heredoc
esc() {
    local s=$1
    s=${s//\\/\\\\}
    s=${s//\"/\\\"}
    s=${s//\$/\\\$}
    s=${s//\`/\\\`}
    printf '%s' "$s"
}

# escape for a curl --config "..." value
curl_esc() {
    local s=$1
    s=${s//\\/\\\\}
    printf '%s' "${s//\"/\\\"}"
}

san() { local s=${1:-}; s=${s//$'\n'/ }; printf '%s' "$s"; }

# ------------------------------------------------------------- profiles -----
profile_get() {  # which field  ->  value
    local var="${1^^}_${2^^}"
    printf '%s' "${!var:-}"
}
profile_exists() { [[ -n "$(profile_get "$1" HOST)" ]]; }
has_fallback()   { profile_exists fallback; }

load_profiles() {
    [[ -r $PROFILES ]] || return 1
    # shellcheck disable=SC1090
    . "$PROFILES"
    return 0
}

save_profiles() {
    mkdir -p "$(dirname "$PROFILES")" 2>/dev/null || true
    umask 077
    {
        printf '# proxy profile store - root only, generated %s\n' "$(date -Is)"
        local w f var
        for w in primary fallback; do
            for f in HOST PORT TYPE USER PASS IP; do
                var="${w^^}_${f}"
                printf '%s=%q\n' "$var" "${!var:-}"
            done
        done
    } > "${PROFILES}.tmp"
    chmod 600 "${PROFILES}.tmp"
    mv "${PROFILES}.tmp" "$PROFILES"
}

resolve_ip() {
    local host=$1
    [[ -z $host ]] && return 1
    if [[ $host =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
        printf '%s' "$host"; return 0
    fi
    local ip
    ip=$(getent ahostsv4 "$host" 2>/dev/null | awk 'NR==1{print $1}')
    [[ -n $ip ]] || return 1
    printf '%s' "$ip"
}

# Resolve now, but fall back to the last known IP when DNS is unavailable
# (which is the normal state when the kill switch is up and the tunnel is down).
# Prefers the cached address because that is the one redsocks.conf was written
# with and the one the kill switch must exempt.
resolve_for() {
    local which=$1 ip
    ip=$(profile_get "$which" IP)
    [[ -n $ip ]] && { printf '%s' "$ip"; return 0; }
    ip=$(resolve_ip "$(profile_get "$which" HOST)" 2>/dev/null || true)
    [[ -n $ip ]] || return 1
    printf '%s' "$ip"
}

# Force a fresh lookup (endpoint may have moved), falling back to the cache.
resolve_fresh() {
    local which=$1 ip
    ip=$(resolve_ip "$(profile_get "$which" HOST)" 2>/dev/null || true)
    [[ -z $ip ]] && ip=$(profile_get "$which" IP)
    [[ -z $ip ]] && return 1
    printf '%s' "$ip"
}

cache_ip() {  # which ip
    local which=$1 ip=$2 var
    [[ -z $ip ]] && return 0
    var="${which^^}_IP"
    [[ "${!var:-}" == "$ip" ]] && return 0
    printf -v "$var" '%s' "$ip"
    save_profiles >/dev/null 2>&1 || true
}

build_proxy_cfg() {  # which -> curl config lines on stdout
    local which=$1 host port type user pass
    host=$(profile_get "$which" HOST) || return 1
    [[ -z $host ]] && return 1
    port=$(profile_get "$which" PORT)
    type=$(profile_get "$which" TYPE)
    user=$(profile_get "$which" USER)
    pass=$(profile_get "$which" PASS)

    case "$type" in
        socks5|socks5h)          printf 'socks5-hostname = "%s"\n' "$host:$port" ;;
        socks4|socks4a)          printf 'socks4a = "%s"\n' "$host:$port" ;;
        http|https|http-connect|http-relay) printf 'proxy = "http://%s"\n' "$host:$port" ;;
        *) return 1 ;;
    esac
    # NOTE: this curl build has no --proxy-password; -U/--proxy-user takes
    # "user:password" as one value. Keeping it in the config (stdin) also
    # keeps the credential out of the process argument list.
    if [[ -n $user ]]; then
        if [[ -n $pass ]]; then
            printf 'proxy-user = "%s"\n' "$(curl_esc "${user}:${pass}")"
        else
            printf 'proxy-user = "%s"\n' "$(curl_esc "$user")"
        fi
    fi
    return 0
}

probe_profile() {  # which -> 0 if healthy, sets PROBE_LAT
    local which=$1 cfg out code t
    cfg=$(build_proxy_cfg "$which") || return 1
    [[ -z $cfg ]] && return 1
    out=$(printf '%s\n' "$cfg" | curl -q -K - \
            --max-time "$PROBE_TIMEOUT" -s -o /dev/null \
            -w '%{http_code} %{time_total}' "$PROBE_URL" 2>/dev/null) || return 1
    code=${out%% *}
    t=${out##* }
    [[ $code =~ ^[23][0-9]{2}$ ]] || return 1
    PROBE_LAT=$t
    return 0
}

fetch_exit_ip() {  # which -> prints exit IP
    local which=$1 cfg ip
    cfg=$(build_proxy_cfg "$which") || return 1
    ip=$(printf '%s\n' "$cfg" | curl -q -K - \
            --max-time 4 -s "$EXITIP_URL" 2>/dev/null) || return 1
    [[ $ip =~ ^[0-9a-fA-F:.]+$ ]] || return 1
    printf '%s' "$ip"
}

# -------------------------------------------------------------- logging -----
ensure_dirs

log_event() {
    local msg; msg=$(san "$1")
    printf '%s  %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$EVENT_LOG" 2>/dev/null || true
    local n
    n=$(wc -l < "$EVENT_LOG" 2>/dev/null || echo 0)
    if is_num "$n" && (( n > LOG_MAX_LINES )); then
        tail -n "$LOG_MAX_LINES" "$EVENT_LOG" > "${EVENT_LOG}.tmp" 2>/dev/null \
            && mv "${EVENT_LOG}.tmp" "$EVENT_LOG"
    fi
    chmod 644 "$EVENT_LOG" 2>/dev/null || true
}

# Structured event: "YYYY-MM-DD HH:MM:SS  LEVEL: message"
log_event_lvl() {
    local level=$1 msg=${2:-}
    log_event "${level}: $(san "$msg")"
    S_LAST_EVENT="${level}: ${msg}"
    S_LAST_EVENT_TS=$(date +%s)
}

notify() {
    local title=$1 body=${2:-}
    command -v notify-send >/dev/null 2>&1 || { [[ -t 1 || -t 2 ]] && printf '\a'; return 0; }

    if [[ -n ${DISPLAY:-}${WAYLAND_DISPLAY:-} ]]; then
        notify-send -a proxy-guard "$title" "$body" >/dev/null 2>&1 || true
    elif command -v loginctl >/dev/null 2>&1; then
        # The monitor usually runs as root under systemd and has no session
        # bus of its own.  Best effort: notify every graphical login.
        local uid user
        for uid in $(loginctl list-sessions --no-legend 2>/dev/null \
                     | awk '{print $2}' | sort -u); do
            [[ -S /run/user/$uid/bus ]] || continue
            user=$(id -un "$uid" 2>/dev/null) || continue
            command -v runuser >/dev/null 2>&1 || break
            runuser -u "$user" -- env \
                DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" \
                DISPLAY="${DISPLAY:-:0}" \
                notify-send -a proxy-guard "$title" "$body" \
                >/dev/null 2>&1 || true
        done
    fi
    [[ -t 1 || -t 2 ]] && printf '\a'
    return 0
}

# ------------------------------------------------------------- redsocks -----
write_redsocks_conf() {  # ip port type user pass
    local ip=$1 port=$2 type=$3 user=$4 pass=$5
    local eu ep
    mkdir -p "$(dirname "$CONF")" 2>/dev/null || true
    eu=$(esc "$user"); ep=$(esc "$pass")
    umask 077
    cat > "${CONF}.tmp" <<EOF
base {
    log_debug = off;
    log_info = on;
    log = "syslog:daemon";
    daemon = on;
    redirector = iptables;
}

redsocks {
    local_ip = 127.0.0.1;
    local_port = $LOCAL_PORT;
    ip = $ip;
    port = $port;
    type = $type;
    login = "$eu";
    password = "$ep";
}
EOF
    chmod 600 "${CONF}.tmp"
    mv "${CONF}.tmp" "$CONF"
}

redsocks_alive() {
    pgrep -x redsocks >/dev/null 2>&1
}

stop_redsocks() {
    systemctl stop redsocks >/dev/null 2>&1 || true
    pkill -x redsocks >/dev/null 2>&1 || true
}

restart_redsocks() {
    # Proxy Guard owns its redsocks instance and its own configuration file
    # (/etc/proxy-guard/redsocks.conf), so it never touches the redsocks
    # package's conffile.  Stop anything already bound to our port first.
    stop_redsocks
    sleep 0.2
    command -v redsocks >/dev/null 2>&1 || return 1
    redsocks -t -c "$CONF" >/dev/null 2>&1 || return 1
    redsocks -c "$CONF" >/dev/null 2>&1 || return 1
    sleep 0.3
    redsocks_alive
}

# ------------------------------------------------------------- iptables -----
chain_exists() { iptables -t nat -nL "$CHAIN" >/dev/null 2>&1; }

exclude_ip() {
    local ip=$1
    [[ -z $ip ]] && return 0
    chain_exists || return 0
    iptables -t nat -C "$CHAIN" -d "$ip/32" -j RETURN >/dev/null 2>&1 && return 0
    iptables -t nat -I "$CHAIN" 1 -d "$ip/32" -j RETURN >/dev/null 2>&1 || true
}

rebuild_chain() {
    local ips=("$@")
    iptables -t nat -D OUTPUT -p tcp -j "$CHAIN" >/dev/null 2>&1 || true
    iptables -t nat -F "$CHAIN" >/dev/null 2>&1 || true
    iptables -t nat -X "$CHAIN" >/dev/null 2>&1 || true
    iptables -t nat -N "$CHAIN" || return 1

    local net ip
    for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 \
               169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 \
               224.0.0.0/4 240.0.0.0/4; do
        iptables -t nat -A "$CHAIN" -d "$net" -j RETURN || return 1
    done
    if (( ${#ips[@]} > 0 )); then
        for ip in "${ips[@]}"; do
            [[ -n $ip ]] && iptables -t nat -A "$CHAIN" -d "$ip/32" -j RETURN
        done
    fi
    iptables -t nat -A "$CHAIN" -p tcp -j REDIRECT --to-ports "$LOCAL_PORT" || return 1
    iptables -t nat -A OUTPUT -p tcp -j "$CHAIN" || return 1
}

routing_enabled() {
    iptables -t nat -C OUTPUT -p tcp -j "$CHAIN" >/dev/null 2>&1
}

disable_routing() {
    iptables -t nat -D OUTPUT -p tcp -j "$CHAIN" >/dev/null 2>&1 || true
    iptables -t nat -F "$CHAIN" >/dev/null 2>&1 || true
    iptables -t nat -X "$CHAIN" >/dev/null 2>&1 || true
    stop_redsocks
}

# ------------------------------------------------------- total stealth ------
# Leak model this closes:
#   * UDP / QUIC / STUN / NTP / plaintext DNS  -> dropped (no direct UDP)
#   * ICMP echo                                -> dropped (no ping-based IP leak)
#   * IPv6                                     -> dropped (redsocks is v4 only)
#   * traffic during a tunnel outage           -> dropped (fail closed)
#   * DNS                                      -> DoT (or TCP/53) through the tunnel
# After nat OUTPUT, tunneled packets are DNAT'd to 127.0.0.1:12345 and leave
# via lo, so "-o lo RETURN" admits exactly the tunnel plus loopback.

stealth_enabled() { [[ -f $STEALTH_MARKER ]]; }

default_ifaces() {
    ip -4 route show default 2>/dev/null \
        | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | sort -u
}

build_ks_chain() {  # proxy ip ...
    local ips=("$@") ip net
    iptables -N "$KS_CHAIN" 2>/dev/null || true
    iptables -F "$KS_CHAIN" 2>/dev/null || return 1

    # The tunnel itself. After nat/OUTPUT a redirected connection is DNAT'd
    # to 127.0.0.1:$LOCAL_PORT and leaves over lo, so "-o lo" admits exactly
    # the tunnel plus genuine loopback traffic and nothing else.
    iptables -A "$KS_CHAIN" -o lo -j RETURN || return 1

    # The upstream proxy endpoints must stay reachable or nothing can work.
    for ip in "${ips[@]}"; do
        [[ -n $ip ]] && iptables -A "$KS_CHAIN" -d "$ip/32" -j RETURN
    done

    # DHCP renewal (broadcast or unicast to the server) - without this the
    # interface loses its lease and the machine falls off the network.
    iptables -A "$KS_CHAIN" -p udp --dport 67 -j RETURN

    # No direct UDP at all: kills QUIC/HTTP3, STUN, NTP, WireGuard, and every
    # plaintext DNS path - including a DHCP-provided resolver on the LAN.
    # Loopback and DHCP above are the only UDP that survives.
    iptables -A "$KS_CHAIN" -p udp -j DROP

    # No direct ICMP: a single ping reveals the real address.
    if (( ! ALLOW_ICMP )); then
        iptables -A "$KS_CHAIN" -p icmp -j DROP
    fi

    # LAN TCP (printers, local SSH, containers) never reaches the internet.
    # Disable with PROXY_ALLOW_LAN=0 for a strict proxy-only policy.
    if (( ALLOW_LAN )); then
        for net in $LAN_NETS; do
            iptables -A "$KS_CHAIN" -d "$net" -j RETURN
        done
    fi

    # Pre-existing direct TCP sessions would keep flowing around the proxy.
    # Strict stealth kills them; PROXY_ALLOW_ESTABLISHED=1 keeps them (and an
    # already-open SSH session) alive at the cost of a brief leak window.
    if (( ALLOW_EST )); then
        iptables -A "$KS_CHAIN" -p tcp -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    fi
    iptables -A "$KS_CHAIN" -j DROP || return 1

    iptables -C OUTPUT -j "$KS_CHAIN" 2>/dev/null || iptables -I OUTPUT 1 -j "$KS_CHAIN" || return 1
    if (( KS_FORWARD )); then
        iptables -C FORWARD -j "$KS_CHAIN" 2>/dev/null || iptables -I FORWARD 1 -j "$KS_CHAIN" || return 1
    fi
    return 0
}

build_v6_block() {
    command -v ip6tables >/dev/null 2>&1 || return 0
    ip6tables -N "$V6_CHAIN" 2>/dev/null || true
    ip6tables -F "$V6_CHAIN" 2>/dev/null || return 1
    ip6tables -A "$V6_CHAIN" -o lo -j RETURN
    ip6tables -A "$V6_CHAIN" -d fe80::/10 -j RETURN
    ip6tables -A "$V6_CHAIN" -d ff00::/8 -j RETURN
    ip6tables -A "$V6_CHAIN" -j DROP || return 1
    ip6tables -C OUTPUT -j "$V6_CHAIN" 2>/dev/null || ip6tables -I OUTPUT 1 -j "$V6_CHAIN" || return 1
    ip6tables -C FORWARD -j "$V6_CHAIN" 2>/dev/null || ip6tables -I FORWARD 1 -j "$V6_CHAIN" || return 1
    return 0
}

# ---- DNS -------------------------------------------------------------------
dns_dropin_write() {  # servers  dot(yes/no)
    mkdir -p "$(dirname "$RESOLVED_DROPIN")" 2>/dev/null || return 1
    {
        printf '[Resolve]\n'
        printf 'DNS=%s\n' "$1"
        printf 'FallbackDNS=\n'
        printf 'Domains=~.\n'
        printf 'DNSOverTLS=%s\n' "$2"
        printf 'DNSSEC=allow-downgrade\n'
        printf 'Cache=yes\n'
    } > "$RESOLVED_DROPIN"
}

dns_reassert_dot() {
    local ifc
    for ifc in $(default_ifaces); do
        resolvectl dns "$ifc" $DOT_SERVERS >/dev/null 2>&1 || true
        resolvectl domain "$ifc" '~.' >/dev/null 2>&1 || true
        resolvectl dnsovertls "$ifc" yes >/dev/null 2>&1 || true
    done
}

dns_enable_dot() {
    command -v resolvectl >/dev/null 2>&1 || return 1
    systemctl is-active --quiet systemd-resolved 2>/dev/null || return 1
    dns_dropin_write "$DOT_SERVERS" yes || return 1
    systemctl restart systemd-resolved >/dev/null 2>&1 || return 1
    dns_reassert_dot
    resolvectl flush-caches >/dev/null 2>&1 || true
    return 0
}

dnsmasq_pid() {
    local p
    p=$(cat "$DNSMASQ_PID" 2>/dev/null || true)
    is_num "$p" && kill -0 "$p" 2>/dev/null && printf '%s' "$p"
}

dns_enable_tcp53() {
    command -v dnsmasq >/dev/null 2>&1 || return 1
    command -v resolvectl >/dev/null 2>&1 || return 1
    systemctl is-active --quiet systemd-resolved 2>/dev/null || return 1
    mkdir -p /etc/dnsmasq.d 2>/dev/null || return 1
    {
        printf 'listen-address=127.0.0.1\n'
        printf 'bind-interfaces\nport=53\n'
        printf 'no-resolv\nno-poll\nno-hosts\n'
        local s
        for s in $DNS53_SERVERS; do printf 'server=%s\n' "$s"; done
        printf 'tcp-upstream\ncache-size=1000\n'
    } > "$DNSMASQ_CONF"

    local pid; pid=$(dnsmasq_pid)
    [[ -n $pid ]] && kill "$pid" 2>/dev/null
    sleep 0.2
    dnsmasq --conf-file="$DNSMASQ_CONF" --pid-file="$DNSMASQ_PID" >/dev/null 2>&1 || return 1
    sleep 0.3
    [[ -n $(dnsmasq_pid) ]] || return 1

    dns_dropin_write "127.0.0.1" no || return 1
    systemctl restart systemd-resolved >/dev/null 2>&1 || true
    dns_reassert_tcp53
    return 0
}

dns_disable() {
    rm -f "$RESOLVED_DROPIN" "$DNSMASQ_CONF" "${DNSMASQ_PID}.mode"
    local pid; pid=$(dnsmasq_pid)
    [[ -n $pid ]] && kill "$pid" 2>/dev/null
    rm -f "$DNSMASQ_PID"
    command -v resolvectl >/dev/null 2>&1 || { systemctl restart systemd-resolved >/dev/null 2>&1 || true; return 0; }
    local ifc
    for ifc in $(default_ifaces); do
        resolvectl revert "$ifc" >/dev/null 2>&1 || true
    done
    systemctl restart systemd-resolved >/dev/null 2>&1 || true
    return 0
}

dns_test() {
    command -v resolvectl >/dev/null 2>&1 || return 1
    local i
    for i in 1 2 3; do
        timeout 5 resolvectl query --legend=no example.com >/dev/null 2>&1 && return 0
        sleep 1
    done
    return 1
}

dns_reassert_tcp53() {
    local ifc
    for ifc in $(default_ifaces); do
        resolvectl dns "$ifc" 127.0.0.1 >/dev/null 2>&1 || true
        resolvectl domain "$ifc" '~.' >/dev/null 2>&1 || true
        resolvectl dnsovertls "$ifc" no >/dev/null 2>&1 || true
    done
    resolvectl flush-caches >/dev/null 2>&1 || true
}

dns_reassert() {
    command -v resolvectl >/dev/null 2>&1 || return 0
    case ${STEALTH_DNS_MODE:-} in
        dot)   dns_reassert_dot ;;
        tcp53) dns_reassert_tcp53 ;;
    esac
    return 0
}

stealth_marker_write() {  # dns ks ips
    (
        umask 077
        {
            printf 'mode=full\n'
            printf 'dns=%s\n' "$1"
            printf 'killswitch=%s\n' "$2"
            printf 'allow_lan=%s\n' "$ALLOW_LAN"
            printf 'icmp=%s\n' "$ALLOW_ICMP"
            printf 'established=%s\n' "$ALLOW_EST"
            printf 'forward=%s\n' "$KS_FORWARD"
            printf 'ips=%s\n' "$3"
            printf 'since=%s\n' "$(date +%s)"
        } > "$STEALTH_MARKER"
    ) || return 1
    chmod 644 "$STEALTH_MARKER" 2>/dev/null || true
}

# The proxy IPs actually written into redsocks.conf and excluded from the
# kill switch. Empty fields become "-" so the marker round-trips cleanly.
stealth_ip_pair() {
    local p f
    p=$(profile_get primary IP 2>/dev/null || true)
    f=$(profile_get fallback IP 2>/dev/null || true)
    printf '%s|%s' "${p:--}" "${f:--}"
}

stealth_dns_setup() {
    local mode=""
    case $DNS_MODE in
        off)   mode=off ;;
        dot)   dns_enable_dot && mode=dot ;;
        tcp53) dns_enable_tcp53 && mode=tcp53 ;;
        *)
            if dns_enable_dot && dns_test; then
                mode=dot
            else
                dns_disable >/dev/null 2>&1 || true
                if dns_enable_tcp53 && dns_test; then
                    mode=tcp53
                else
                    dns_disable >/dev/null 2>&1 || true
                    mode=off
                fi
            fi
            ;;
    esac
    STEALTH_DNS_MODE=$mode
    return 0
}

stealth_apply() {
    load_profiles >/dev/null 2>&1 || return 1
    local pip fip
    pip=$(resolve_for primary 2>/dev/null || true)
    fip=$(resolve_for fallback 2>/dev/null || true)
    [[ -n $pip ]] && cache_ip primary "$pip"
    [[ -n $fip ]] && cache_ip fallback "$fip"

    if (( KILLSWITCH )); then
        [[ -z $pip ]] && return 1     # never black-hole the host without a proxy IP
        build_ks_chain "$pip" "$fip" || return 1
    fi
    build_v6_block >/dev/null 2>&1 || true

    stealth_dns_setup
    STEALTH_IPS=$(stealth_ip_pair)
    stealth_marker_write "$STEALTH_DNS_MODE" "$KILLSWITCH" "$STEALTH_IPS" || return 1
    return 0
}

stealth_read_marker() {
    STEALTH_DNS_MODE=""
    STEALTH_KS="1"
    STEALTH_IPS="-"
    STEALTH_LAN="$ALLOW_LAN"
    STEALTH_ICMP="$ALLOW_ICMP"
    STEALTH_EST="$ALLOW_EST"
    STEALTH_FWD="$KS_FORWARD"
    [[ -r $STEALTH_MARKER ]] || return 1
    local k v
    while IFS='=' read -r k v; do
        case $k in
            dns) STEALTH_DNS_MODE=$v ;;
            killswitch) STEALTH_KS=$v ;;
            ips) STEALTH_IPS=$v ;;
            allow_lan) STEALTH_LAN=$v ;;
            icmp) STEALTH_ICMP=$v ;;
            established) STEALTH_EST=$v ;;
            forward) STEALTH_FWD=$v ;;
        esac
    done < "$STEALTH_MARKER"
    return 0
}

# Rebuild only the kill-switch rules when a proxy endpoint resolves to a new
# address (typical on failover). Cheap: no resolver restart, no DNS churn.
stealth_sync_ips() {
    stealth_enabled || return 0
    stealth_read_marker || true
    local pair pip fip
    pair=$(stealth_ip_pair)
    [[ ${STEALTH_IPS:-} == "$pair" ]] && return 0
    pip=${pair%%|*}; fip=${pair#*|}
    [[ $pip == - ]] && pip=""
    [[ $fip == - ]] && fip=""
    [[ -z $pip ]] && return 1
    if (( KILLSWITCH )); then
        build_ks_chain "$pip" "$fip" >/dev/null 2>&1 || return 1
    fi
    STEALTH_IPS=$pair
    stealth_marker_write "$STEALTH_DNS_MODE" "${STEALTH_KS:-1}" "$pair" || true
    return 0
}

stealth_remove() {
    iptables -D OUTPUT -j "$KS_CHAIN" >/dev/null 2>&1 || true
    iptables -D FORWARD -j "$KS_CHAIN" >/dev/null 2>&1 || true
    iptables -F "$KS_CHAIN" >/dev/null 2>&1 || true
    iptables -X "$KS_CHAIN" >/dev/null 2>&1 || true
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -D OUTPUT -j "$V6_CHAIN" >/dev/null 2>&1 || true
        ip6tables -D FORWARD -j "$V6_CHAIN" >/dev/null 2>&1 || true
        ip6tables -F "$V6_CHAIN" >/dev/null 2>&1 || true
        ip6tables -X "$V6_CHAIN" >/dev/null 2>&1 || true
    fi
    if [[ -f $RESOLVED_DROPIN || -f $DNSMASQ_CONF || -f $STEALTH_MARKER ]]; then
        dns_disable
    fi
    rm -f "$STEALTH_MARKER"
    STEALTH_DNS_MODE=""
    STEALTH_IPS="-"
    return 0
}

stealth_ensure() {
    stealth_enabled || return 0
    stealth_read_marker || true
    local need=0
    if [[ ${STEALTH_KS:-1} == 1 ]]; then
        iptables -C OUTPUT -j "$KS_CHAIN" >/dev/null 2>&1 || need=1
        iptables -C FORWARD -j "$KS_CHAIN" >/dev/null 2>&1 || need=1
    fi
    if command -v ip6tables >/dev/null 2>&1; then
        ip6tables -C OUTPUT -j "$V6_CHAIN" >/dev/null 2>&1 || need=1
        ip6tables -C FORWARD -j "$V6_CHAIN" >/dev/null 2>&1 || need=1
    fi
    if (( need )); then
        stealth_apply >/dev/null 2>&1 || true
    else
        stealth_sync_ips >/dev/null 2>&1 || true
        if [[ $STEALTH_DNS_MODE == tcp53 && -z $(dnsmasq_pid) ]]; then
            dns_enable_tcp53 >/dev/null 2>&1 || true
        fi
    fi
    return 0
}

# --------------------------------------------------------------- status -----
# status file fields (plain k=v, no secrets):
#   state profile endpoint host port ptype ip lat exitip since started
#   checks fails last_event last_event_ts interval primary fallback updated
#   display active ok_checks fail_checks disconnects reconnects
#   total_up total_down longest last_ok_ts last_down_ts last_check_ts
#   recovered_until
S_STATE="STOPPED"; S_DISPLAY="STOPPED"; S_PROFILE="none"; S_ENDPOINT="-"
S_HOST="-"; S_PORT="-"; S_PTYPE="-"; S_IP="-"; S_LAT="-"; S_EXITIP="-"
S_SINCE=0; S_STARTED=0; S_CHECKS=0; S_FAILS=0
S_LAST_EVENT="-"; S_LAST_EVENT_TS=0; S_INTERVAL="$CHECK_INTERVAL"
S_PRIMARY="-"; S_FALLBACK="-"; S_UPDATED=0; S_ACTIVE_LABEL="-"
S_STEALTH="off"; S_DNS="-"
S_OK=0; S_FAILCHK=0; S_DISCONNECTS=0; S_RECONNECTS=0
S_TOTAL_UP=0; S_TOTAL_DOWN=0; S_LONGEST=0
S_LAST_OK_TS=0; S_LAST_DOWN_TS=0; S_LAST_CHECK_TS=0; S_RECOVERED_UNTIL=0

write_status() {
    local tmp="${STATUS_FILE}.tmp" k v
    {
        for k in state display profile endpoint host port ptype ip lat exitip \
                 since started checks fails last_event last_event_ts \
                 interval primary fallback stealth dns updated active \
                 ok_checks fail_checks disconnects reconnects total_up total_down \
                 longest last_ok_ts last_down_ts last_check_ts recovered_until; do
            case $k in
                state) v=$S_STATE ;; display) v=$S_DISPLAY ;;
                profile) v=$S_PROFILE ;;
                endpoint) v=$S_ENDPOINT ;; host) v=$S_HOST ;;
                port) v=$S_PORT ;; ptype) v=$S_PTYPE ;;
                ip) v=$S_IP ;; lat) v=$S_LAT ;; exitip) v=$S_EXITIP ;;
                since) v=$S_SINCE ;; started) v=$S_STARTED ;;
                checks) v=$S_CHECKS ;; fails) v=$S_FAILS ;;
                last_event) v=$S_LAST_EVENT ;;
                last_event_ts) v=$S_LAST_EVENT_TS ;;
                interval) v=$S_INTERVAL ;; primary) v=$S_PRIMARY ;;
                fallback) v=$S_FALLBACK ;; stealth) v=$S_STEALTH ;;
                dns) v=$S_DNS ;; updated) v=$S_UPDATED ;;
                active) v=$S_ACTIVE_LABEL ;;
                ok_checks) v=$S_OK ;; fail_checks) v=$S_FAILCHK ;;
                disconnects) v=$S_DISCONNECTS ;; reconnects) v=$S_RECONNECTS ;;
                total_up) v=$S_TOTAL_UP ;; total_down) v=$S_TOTAL_DOWN ;;
                longest) v=$S_LONGEST ;;
                last_ok_ts) v=$S_LAST_OK_TS ;;
                last_down_ts) v=$S_LAST_DOWN_TS ;;
                last_check_ts) v=$S_LAST_CHECK_TS ;;
                recovered_until) v=$S_RECOVERED_UNTIL ;;
            esac
            printf '%s=%s\n' "$k" "$(san "$v")"
        done
    } > "$tmp" 2>/dev/null || return 1
    mv "$tmp" "$STATUS_FILE" 2>/dev/null || return 1
    chmod 644 "$STATUS_FILE" 2>/dev/null || true
}

declare -A ST=()
read_status() {
    ST=()
    [[ -r $STATUS_FILE ]] || return 1
    local k v
    while IFS='=' read -r k v; do
        [[ -n $k ]] && ST["$k"]=$v
    done < "$STATUS_FILE"
    return 0
}

write_stopped_status() {
    # Preserve the accumulated health counters when the monitor stops.
    sync_counters_from_status
    S_STATE="STOPPED"
    S_DISPLAY="STOPPED"
    S_RECOVERED_UNTIL=0
    S_UPDATED=$(date +%s)
    write_status
}

# Short-lived commands (stealth on/off) rewrite the status file; pull the
# counters the monitor published so they are not reset to zero.
sync_counters_from_status() {
    read_status >/dev/null 2>&1 || return 0
    S_OK=${ST[ok_checks]:-$S_OK}
    S_FAILCHK=${ST[fail_checks]:-$S_FAILCHK}
    S_DISCONNECTS=${ST[disconnects]:-$S_DISCONNECTS}
    S_RECONNECTS=${ST[reconnects]:-$S_RECONNECTS}
    S_TOTAL_UP=${ST[total_up]:-$S_TOTAL_UP}
    S_TOTAL_DOWN=${ST[total_down]:-$S_TOTAL_DOWN}
    S_LONGEST=${ST[longest]:-$S_LONGEST}
    S_LAST_OK_TS=${ST[last_ok_ts]:-$S_LAST_OK_TS}
    S_LAST_DOWN_TS=${ST[last_down_ts]:-$S_LAST_DOWN_TS}
    S_LAST_CHECK_TS=${ST[last_check_ts]:-$S_LAST_CHECK_TS}
    S_RECOVERED_UNTIL=${ST[recovered_until]:-$S_RECOVERED_UNTIL}
}

# -------------------------------------------------------------- locking -----
monitor_running() {
    [[ -d $STATE_DIR ]] || return 1
    local fd
    exec {fd}>"$LOCK_FILE" 2>/dev/null || return 1
    if flock -n "$fd" 2>/dev/null; then
        flock -u "$fd" 2>/dev/null || true
        exec {fd}>&-
        return 1
    fi
    exec {fd}>&-
    return 0
}

acquire_lock() {
    mkdir -p "$STATE_DIR"
    exec 9>"$LOCK_FILE"
    flock -n 9 || return 1
    printf '%s\n' "$$" > "$PID_FILE"
    return 0
}

# ------------------------------------------------------------ applying ------
set_profile_globals() {  # which -> sets S_HOST etc (non-secret display data)
    local which=$1
    S_PROFILE=$which
    S_HOST=$(profile_get "$which" HOST)
    S_PORT=$(profile_get "$which" PORT)
    S_PTYPE=$(profile_get "$which" TYPE)
    S_ENDPOINT="${S_PTYPE}://${S_HOST}:${S_PORT}"
    if [[ $which == primary ]]; then S_ACTIVE_LABEL="Primary"; else S_ACTIVE_LABEL="Backup"; fi
    S_IP="-"
    S_LAT="-"
}

apply_profile() {  # which -> 0 on success
    local which=$1 host port type user pass ip
    host=$(profile_get "$which" HOST)
    port=$(profile_get "$which" PORT)
    type=$(profile_get "$which" TYPE)
    user=$(profile_get "$which" USER)
    pass=$(profile_get "$which" PASS)

    [[ -z $host ]] && return 1
    [[ -z $type ]] && type=socks5

    ip=$(resolve_fresh "$which") || return 1
    write_redsocks_conf "$ip" "$port" "$type" "$user" "$pass" || return 1
    exclude_ip "$ip"
    restart_redsocks || return 1
    cache_ip "$which" "$ip"
    stealth_enabled && stealth_sync_ips >/dev/null 2>&1 || true

    set_profile_globals "$which"
    S_IP=$ip
    S_SINCE=$(date +%s)
    return 0
}

# -------------------------------------------------------------- monitor -----
# Persistent health statistics live in $STATS_FILE so they survive a monitor
# restart.  They are plain counters, never credentials.
MON_ACTIVE=""
MON_FAILS=0
MON_CHECKS=0
MON_STARTED=0
MON_STATE=""
MON_LAST_PRIMARY_TRY=0
MON_LAST_EXITIP=0
MON_LAST_DNS=0
MON_LAST_DNS_RETRY=0
MON_EXITIP=""
MON_LAST_TICK=0
MON_LAST_SAVE=0
MON_OK=0
MON_FAILCHK=0
MON_DISCONNECTS=0
MON_RECONNECTS=0
MON_TOTAL_UP=0
MON_TOTAL_DOWN=0
MON_LONGEST=0
MON_UP_RUN=0
MON_LAST_OK=0
MON_LAST_DOWN=0
MON_STABLE=""

stats_load() {
    [[ -r $STATS_FILE ]] || return 0
    local k v
    while IFS='=' read -r k v; do
        is_num "$v" || continue
        case $k in
            ok)          MON_OK=$v ;;
            fails)       MON_FAILCHK=$v ;;
            disconnects) MON_DISCONNECTS=$v ;;
            reconnects)  MON_RECONNECTS=$v ;;
            total_up)    MON_TOTAL_UP=$v ;;
            total_down)  MON_TOTAL_DOWN=$v ;;
            longest)     MON_LONGEST=$v ;;
            last_ok)     MON_LAST_OK=$v ;;
            last_down)   MON_LAST_DOWN=$v ;;
        esac
    done < "$STATS_FILE"
    MON_UP_RUN=0
    return 0
}

stats_save() {
    local tmp="${STATS_FILE}.tmp"
    {
        printf 'ok=%s\n' "$MON_OK"
        printf 'fails=%s\n' "$MON_FAILCHK"
        printf 'disconnects=%s\n' "$MON_DISCONNECTS"
        printf 'reconnects=%s\n' "$MON_RECONNECTS"
        printf 'total_up=%s\n' "$MON_TOTAL_UP"
        printf 'total_down=%s\n' "$MON_TOTAL_DOWN"
        printf 'longest=%s\n' "$MON_LONGEST"
        printf 'last_ok=%s\n' "$MON_LAST_OK"
        printf 'last_down=%s\n' "$MON_LAST_DOWN"
    } > "$tmp" 2>/dev/null && mv "$tmp" "$STATS_FILE"
    chmod 644 "$STATS_FILE" 2>/dev/null || true
}

# ---- dashboard box ---------------------------------------------------------
BOX_W=64

box_top() { printf '%s╔%s╗%s\n' "$C_CYN" "$(printf '═%.0s' $(seq 1 "$BOX_W"))" "$C_RST"; }
box_sep() { printf '%s╠%s╣%s\n' "$C_CYN" "$(printf '═%.0s' $(seq 1 "$BOX_W"))" "$C_RST"; }
box_bot() { printf '%s╚%s╝%s\n' "$C_CYN" "$(printf '═%.0s' $(seq 1 "$BOX_W"))" "$C_RST"; }

box_header() {
    local left="  PROXY GUARD" right="$(date '+%Y-%m-%d %H:%M:%S')  "
    local pad=$(( BOX_W - ${#left} - ${#right} ))
    (( pad < 0 )) && pad=0
    printf '%s║%s%s%s%s%*s%s%s%s%s║%s\n' \
        "$C_CYN" "$C_RST" "$C_B$C_CYN" "$left" "$C_RST" \
        "$pad" "" "$C_DIM" "$right" "$C_RST" "$C_CYN" "$C_RST"
}

box_text() {  # text [color]
    local t=${1:-}
    local color=${2:-}
    local vis="  $t"
    local pad=$(( BOX_W - ${#vis} ))
    if (( pad < 0 )); then vis="${vis:0:BOX_W-3}..."; pad=0; fi
    printf '%s║%s%s%s%s%*s%s║%s\n' \
        "$C_CYN" "$C_RST" "$color" "$vis" "$C_RST" "$pad" "" "$C_CYN" "$C_RST"
}

box_kv() {  # label value [color]
    local label=${1:-} value=${2:--} color=${3:-}
    local max=$(( BOX_W - 23 ))
    if (( ${#value} > max )); then value="${value:0:max-3}..."; fi
    local pad=$(( BOX_W - 21 - ${#value} ))
    (( pad < 0 )) && pad=0
    printf '%s║%s  %s%-18s%s %s%s%s%*s%s║%s\n' \
        "$C_CYN" "$C_RST" "$C_GRY" "$label" "$C_RST" \
        "$color" "$value" "$C_RST" "$pad" "" "$C_CYN" "$C_RST"
}

render_dashboard() {
    read_status || true
    local now; now=$(date +%s)
    local state=${ST[state]:-STOPPED}
    local dstate; dstate=$(effective_display "$state" "${ST[recovered_until]:-0}" "$now")
    local dcolor; dcolor=$(display_color "$dstate")

    local since=${ST[since]:-0} started=${ST[started]:-0}
    is_num "$since" || since=0; is_num "$started" || started=0
    [[ $state == STOPPED || $state == DROPPED ]] && since=0
    local up=0 mon=0
    (( since > 0 )) && up=$(( now - since ))
    (( started > 0 )) && mon=$(( now - started ))

    local last=${ST[last_check_ts]:-0}
    is_num "$last" || last=0
    local last_txt="-"
    (( last > 0 )) && last_txt=$(fmt_age $(( now - last )))

    printf '\033[2J\033[H'
    box_top
    box_header
    box_sep
    box_kv "STATUS" "● $dstate" "$dcolor"
    box_kv "ACTIVE" "${ST[active]:--}"
    box_kv "ENDPOINT" "${ST[endpoint]:--}"
    box_kv "EXIT IP" "${ST[exitip]:--}"
    box_kv "LATENCY" "$(fmt_ms "${ST[lat]:-}")"
    box_kv "UPTIME" "$(fmt_dur "$up")"
    box_kv "LAST CHECK" "$last_txt"
    box_sep
    box_text "CONNECTION HEALTH" "$C_GRY"
    box_kv "Successful checks" "$(fmt_num "${ST[ok_checks]:-0}")"
    box_kv "Failed checks" "$(fmt_num "${ST[fail_checks]:-0}")"
    box_kv "Disconnects" "$(fmt_num "${ST[disconnects]:-0}")"
    box_kv "Reconnects" "$(fmt_num "${ST[reconnects]:-0}")"
    box_kv "Total uptime" "$(fmt_dur "${ST[total_up]:-0}")"
    box_kv "Total downtime" "$(fmt_dur "${ST[total_down]:-0}")"
    box_kv "Longest connection" "$(fmt_dur "${ST[longest]:-0}")"
    if is_num "${ST[last_down_ts]:-0}" && (( ${ST[last_down_ts]:-0} > 0 )); then
        box_kv "Last disconnection" \
            "$(date -d "@${ST[last_down_ts]}" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf '%s' '-')"
    else
        box_kv "Last disconnection" "Never"
    fi
    box_sep
    box_text "EVENTS" "$C_GRY"
    if [[ -r $EVENT_LOG ]]; then
        local shown=0 line ts rest
        while IFS= read -r line; do
            ts=${line:11:8}
            rest=${line:20}
            rest=${rest# }
            box_text "[${ts}] ${rest}" "$C_DIM"
            shown=$(( shown + 1 ))
        done < <(tail -n 5 "$EVENT_LOG" 2>/dev/null)
        (( shown == 0 )) && box_text "(no events yet)" "$C_DIM"
    else
        box_text "(no events yet)" "$C_DIM"
    fi
    box_bot

    local st=${ST[stealth]:-off} stc=$C_RED
    [[ $st == on ]] && stc=$C_GRN
    printf '\n  %sSTEALTH%s %s%s%s' "$C_GRY" "$C_RST" "$stc" "${st^^}" "$C_RST"
    [[ $st == on ]] && printf '  %s· kill switch, IPv6 drop, DNS %s%s' \
        "$C_DIM" "${ST[dns]:-?}" "$C_RST"
    printf '   %smonitor up %s · every %ss%s\n' \
        "$C_DIM" "$(fmt_dur "$mon")" "${ST[interval]:-$CHECK_INTERVAL}" "$C_RST"

    local age=$(( now - ${ST[updated]:-0} ))
    [[ $age =~ ^-?[0-9]+$ ]] || age=9999
    (( age < 0 )) && age=0
    (( age > 10 )) && printf '  %sstale status: %ss since last monitor update%s\n' \
        "$C_RED" "$age" "$C_RST"
    printf '  %sCtrl-C to close this dashboard (monitor keeps running)%s\n' "$C_DIM" "$C_RST"
}

# ------------------------------------------------------------ the loop ------
monitor_set_state() {
    local new=$1 detail=${2:-}
    [[ $new == "$MON_STATE" ]] && return 0
    local old=$MON_STATE now
    now=$(date +%s)
    MON_STATE=$new
    S_STATE=$new

    # Count a disconnect when a working link is lost and a reconnect when
    # service is restored (on the backup or back on the primary).  A probe
    # blip on the backup that returns to the backup is not a disconnect.
    local lost=0 recovered=0
    case "$old:$new" in
        ACTIVE:FAILOVER|ACTIVE:DROPPED)
            lost=1
            ;;
        RETRY:FAILOVER)
            [[ ${MON_STABLE:-} == ACTIVE ]] && lost=1
            ;;
        RETRY:DROPPED|FAILOVER:DROPPED)
            [[ -n ${MON_STABLE:-} ]] && lost=1
            ;;
    esac
    case "$old:$new" in
        FAILOVER:ACTIVE|DROPPED:ACTIVE|DROPPED:FAILOVER)
            recovered=1
            ;;
    esac
    if (( lost )); then
        MON_DISCONNECTS=$(( MON_DISCONNECTS + 1 ))
        MON_LAST_DOWN=$now
    fi
    if (( recovered )); then
        MON_RECONNECTS=$(( MON_RECONNECTS + 1 ))
    fi
    if [[ $old == FAILOVER || $old == DROPPED ]] && [[ $new == ACTIVE ]]; then
        S_RECOVERED_UNTIL=$(( now + RECOVERED_HOLD ))
    fi
    case $new in
        ACTIVE|FAILOVER|DROPPED) MON_STABLE=$new ;;
    esac

    case $new in
        ACTIVE)
            if [[ $old == FAILOVER || $old == DROPPED ]]; then
                log_event_lvl RECOVERED "primary endpoint recovered"
                log_event_lvl SUCCESS "primary connection restored"
                notify "Proxy Guard: primary recovered" \
                    "Traffic is back on the primary endpoint"
            elif [[ -z $old ]]; then
                log_event_lvl SUCCESS "primary connected"
                notify "Proxy Guard: connected" "Primary proxy is healthy"
            fi
            ;;
        RETRY)
            log_event_lvl WARNING "connection unstable (${MON_FAILS}/${FAIL_THRESHOLD} failed probes)"
            notify "Proxy Guard: connection unstable" "Health probe failed; retrying"
            ;;
        FAILOVER)
            if [[ $old == DROPPED ]]; then
                log_event_lvl SUCCESS "backup connection restored"
            else
                log_event_lvl FAILOVER "primary endpoint unreachable, backup engaged"
                log_event_lvl SUCCESS "backup connection established"
            fi
            notify "Proxy Guard: failover active" "Running on the backup proxy"
            ;;
        DROPPED)
            S_ACTIVE_LABEL="-"
            log_event_lvl ERROR "no usable endpoint"
            notify "Proxy Guard: disconnected" "Primary and backup are unreachable"
            ;;
    esac

    [[ -n $detail ]] && S_LAST_EVENT="$(display_label "$new") - $detail"
    S_LAST_EVENT_TS=$now
    stats_save
    return 0
}

MON_CLEANED=0
monitor_cleanup() {
    (( MON_CLEANED )) && return 0
    MON_CLEANED=1
    stats_save
    S_OK=$MON_OK; S_FAILCHK=$MON_FAILCHK
    S_DISCONNECTS=$MON_DISCONNECTS; S_RECONNECTS=$MON_RECONNECTS
    S_TOTAL_UP=$MON_TOTAL_UP; S_TOTAL_DOWN=$MON_TOTAL_DOWN
    S_LONGEST=$MON_LONGEST
    S_LAST_OK_TS=$MON_LAST_OK; S_LAST_DOWN_TS=$MON_LAST_DOWN
    S_STATE="STOPPED"; S_DISPLAY="STOPPED"; S_RECOVERED_UNTIL=0
    S_UPDATED=$(date +%s)
    write_status
    rm -f "$PID_FILE" 2>/dev/null || true
    log_event "monitor stopped"
}

monitor_loop() {  # $1 = 1 -> render dashboard
    local render=${1:-0}
    local interval=$CHECK_INTERVAL

    ensure_dirs
    if ! acquire_lock; then
        (( render )) && { printf 'monitor already running\n'; sleep 1; }
        return 0
    fi
    MON_STARTED=$(date +%s)
    MON_LAST_TICK=$MON_STARTED
    MON_LAST_SAVE=$MON_STARTED
    S_STARTED=$MON_STARTED
    trap 'monitor_cleanup; exit 0' INT TERM
    trap 'monitor_cleanup' EXIT

    load_profiles || { log_event "monitor: no profiles file"; write_stopped_status; return 1; }
    stats_load
    S_OK=$MON_OK; S_FAILCHK=$MON_FAILCHK
    S_DISCONNECTS=$MON_DISCONNECTS; S_RECONNECTS=$MON_RECONNECTS
    S_TOTAL_UP=$MON_TOTAL_UP; S_TOTAL_DOWN=$MON_TOTAL_DOWN
    S_LONGEST=$MON_LONGEST
    S_LAST_OK_TS=$MON_LAST_OK; S_LAST_DOWN_TS=$MON_LAST_DOWN

    S_PRIMARY="$(profile_get primary TYPE)://$(profile_get primary HOST):$(profile_get primary PORT)"
    if has_fallback; then
        S_FALLBACK="$(profile_get fallback TYPE)://$(profile_get fallback HOST):$(profile_get fallback PORT)"
    else
        S_FALLBACK="none"
    fi
    S_INTERVAL=$interval
    stealth_read_marker || true
    if stealth_enabled; then S_STEALTH=on; S_DNS=${STEALTH_DNS_MODE:--}; else S_STEALTH=off; S_DNS=-; fi

    log_event "monitor started (interval ${interval}s, threshold ${FAIL_THRESHOLD})"

    MON_ACTIVE=primary
    if ! apply_profile primary; then
        if has_fallback; then
            monitor_set_state "RETRY" "primary failed to start, trying fallback"
            if apply_profile fallback; then
                MON_ACTIVE=fallback
                MON_LAST_PRIMARY_TRY=$(date +%s)
                monitor_set_state "FAILOVER" "started on fallback"
            else
                monitor_set_state "DROPPED" "both endpoints failed to start"
            fi
        else
            monitor_set_state "DROPPED" "primary failed to start"
        fi
    else
        monitor_set_state "ACTIVE" "monitor attached to primary"
    fi

    while :; do
        local now; now=$(date +%s)
        MON_CHECKS=$(( MON_CHECKS + 1 ))
        S_CHECKS=$MON_CHECKS
        S_LAST_CHECK_TS=$now

        # --- keep stealth rules alive, re-assert per-link DNS ------------
        stealth_ensure
        if (( now - MON_LAST_DNS >= 30 )); then
            MON_LAST_DNS=$now
            stealth_enabled && dns_reassert
        fi
        if stealth_enabled; then
            S_STEALTH=on
            S_DNS=${STEALTH_DNS_MODE:--}
        else
            S_STEALTH=off; S_DNS=-
        fi

        # --- self-heal local plumbing first (reboot, redsocks crash) ------
        if ! routing_enabled; then
            local pip fip
            pip=$(resolve_for primary 2>/dev/null || true)
            fip=$(resolve_for fallback 2>/dev/null || true)
            # never install a redirect without excluding the proxy itself
            [[ -n $pip ]] && rebuild_chain "$pip" "$fip" >/dev/null 2>&1 || true
        fi
        if ! redsocks_alive; then
            # re-apply the active profile: rewrites conf from the current
            # profile store (DNS may have moved) and restarts redsocks
            apply_profile "$MON_ACTIVE" >/dev/null 2>&1 \
                || restart_redsocks >/dev/null 2>&1 || true
        fi

        # --- probe the active upstream ------------------------------------
        local alive=0 lat=""
        if probe_profile "$MON_ACTIVE"; then
            alive=1
            lat=$PROBE_LAT
        fi
        local ralive=0 routed=0
        redsocks_alive && ralive=1
        routing_enabled && routed=1

        local healthy=0
        (( alive && ralive && routed )) && healthy=1

        # --- connection health accounting ---------------------------------
        if (( healthy )); then
            MON_OK=$(( MON_OK + 1 ))
            MON_LAST_OK=$now
        else
            MON_FAILCHK=$(( MON_FAILCHK + 1 ))
        fi
        local elapsed=$(( now - MON_LAST_TICK ))
        (( elapsed < 0 )) && elapsed=0
        (( elapsed > 120 )) && elapsed=120
        MON_LAST_TICK=$now
        if (( healthy )); then
            MON_TOTAL_UP=$(( MON_TOTAL_UP + elapsed ))
            MON_UP_RUN=$(( MON_UP_RUN + elapsed ))
            (( MON_UP_RUN > MON_LONGEST )) && MON_LONGEST=$MON_UP_RUN
        else
            MON_TOTAL_DOWN=$(( MON_TOTAL_DOWN + elapsed ))
            MON_UP_RUN=0
        fi

        if (( healthy )); then
            MON_FAILS=0
            S_FAILS=0
            S_LAT=$lat

            # Stealth armed but DNS failed when it was applied (typical at boot
            # before the network was up): keep retrying while the tunnel works.
            if stealth_enabled && [[ ${STEALTH_DNS_MODE:-} == off ]] \
               && (( now - MON_LAST_DNS_RETRY >= 120 )); then
                MON_LAST_DNS_RETRY=$now
                log_event "dns transport retry (tunnel healthy)"
                stealth_dns_setup
                stealth_marker_write "$STEALTH_DNS_MODE" "${STEALTH_KS:-1}" \
                    "$(stealth_ip_pair)" >/dev/null 2>&1 || true
                S_DNS=$STEALTH_DNS_MODE
            fi

            # Periodic primary recovery check. Probe first, switch only if
            # primary actually answers - never tear down a working backup.
            if [[ $MON_ACTIVE == fallback ]] && (( now - MON_LAST_PRIMARY_TRY >= RECOVER_INTERVAL )); then
                MON_LAST_PRIMARY_TRY=$now
                if probe_profile primary; then
                    log_event_lvl INFO "primary endpoint answers, switching back"
                    local saved_since=$S_SINCE
                    if apply_profile primary; then
                        MON_ACTIVE=primary
                        MON_FAILS=0
                        monitor_set_state "ACTIVE" "primary recovered, switched back"
                    else
                        S_SINCE=$saved_since
                        apply_profile fallback >/dev/null 2>&1 || true
                        S_LAT=$lat
                    fi
                fi
            fi

            if [[ $MON_ACTIVE == fallback ]]; then
                monitor_set_state "FAILOVER" "backup endpoint healthy"
            else
                monitor_set_state "ACTIVE" "primary endpoint healthy"
            fi

            if (( now - MON_LAST_EXITIP >= 60 )); then
                MON_LAST_EXITIP=$now
                MON_EXITIP=$(fetch_exit_ip "$MON_ACTIVE" 2>/dev/null || true)
            fi
            S_EXITIP=${MON_EXITIP:--}
        else
            MON_FAILS=$(( MON_FAILS + 1 ))
            S_FAILS=$MON_FAILS
            S_EXITIP=${MON_EXITIP:--}

            if (( MON_FAILS < FAIL_THRESHOLD )); then
                monitor_set_state "RETRY" "probe failed (${MON_FAILS}/${FAIL_THRESHOLD})"
            elif [[ $MON_ACTIVE == primary ]]; then
                if has_fallback; then
                    if apply_profile fallback; then
                        MON_ACTIVE=fallback
                        MON_FAILS=0
                        MON_LAST_PRIMARY_TRY=$now
                        monitor_set_state "FAILOVER" "primary unreachable, backup engaged"
                    else
                        monitor_set_state "DROPPED" "primary down and backup unreachable"
                    fi
                else
                    monitor_set_state "DROPPED" "endpoint unreachable, no fallback configured"
                fi
            else
                # On fallback and it is down: switch back only if primary answers.
                if (( now - MON_LAST_PRIMARY_TRY >= RECOVER_INTERVAL )) \
                   && probe_profile primary && apply_profile primary; then
                    MON_ACTIVE=primary
                    MON_FAILS=0
                    monitor_set_state "ACTIVE" "backup down, primary recovered"
                else
                    monitor_set_state "DROPPED" "both endpoints unreachable"
                fi
            fi
        fi

        # --- publish ------------------------------------------------------
        S_OK=$MON_OK; S_FAILCHK=$MON_FAILCHK
        S_DISCONNECTS=$MON_DISCONNECTS; S_RECONNECTS=$MON_RECONNECTS
        S_TOTAL_UP=$MON_TOTAL_UP; S_TOTAL_DOWN=$MON_TOTAL_DOWN
        S_LONGEST=$MON_LONGEST
        S_LAST_OK_TS=$MON_LAST_OK; S_LAST_DOWN_TS=$MON_LAST_DOWN
        S_DISPLAY=$(effective_display "$MON_STATE" "$S_RECOVERED_UNTIL" "$now")
        S_UPDATED=$(date +%s)
        write_status

        if (( now - MON_LAST_SAVE >= 60 )); then
            MON_LAST_SAVE=$now
            stats_save
        fi

        if (( render )); then
            render_dashboard
        fi

        # Test hook: stop after N ticks.  Unset/0 means run forever.
        if [[ ${PROXY_MONITOR_MAX_TICKS:-0} =~ ^[0-9]+$ ]] \
           && (( PROXY_MONITOR_MAX_TICKS > 0 )) \
           && (( MON_CHECKS >= PROXY_MONITOR_MAX_TICKS )); then
            break
        fi

        sleep "$interval" &
        wait $! 2>/dev/null || true
    done
}

# ----------------------------------------------------------- systemd -------
install_service() {
    [[ -d /run/systemd/system ]] || return 1

    # The Debian package ships /lib/systemd/system/proxy-guard.service and
    # dpkg owns it.  Never overwrite a packaged unit from here.
    if [[ -f $PACKAGED_UNIT ]]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
        systemctl restart "$SERVICE_NAME" || return 1
        return 0
    fi

    # Standalone (source checkout) install: generate a unit.
    cat > "$UNIT_FILE" <<EOF
[Unit]
Description=Proxy Guard - SOCKS5 liveness monitor, automatic failover, kill switch
Documentation=man:proxy(1)
Wants=network-online.target
After=network-online.target redsocks.service
Conflicts=redsocks.service
ConditionPathExists=$PROFILES
StartLimitIntervalSec=0

[Service]
Type=simple
ExecStart=$SELF __monitor
Restart=always
RestartSec=5
Nice=5
StandardOutput=null
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload || return 1
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || true
    systemctl restart "$SERVICE_NAME" || return 1
    return 0
}

start_monitor() {
    ensure_dirs
    if install_service; then
        return 0
    fi
    monitor_running && return 0
    nohup "$SELF" __monitor >/dev/null 2>&1 &
    printf '%s\n' "$!" > "$PID_FILE"
    disown 2>/dev/null || true
    return 0
}

stop_monitor() {
    systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
    if [[ -f $PID_FILE ]]; then
        local pid; pid=$(cat "$PID_FILE" 2>/dev/null || true)
        if is_num "$pid"; then kill "$pid" >/dev/null 2>&1 || true; fi
        rm -f "$PID_FILE"
    fi
    pkill -f "${SELF} __monitor" >/dev/null 2>&1 || true
    return 0
}

# -------------------------------------------------------------- commands ----
cmd_help() {
    cat <<EOF
proxy - transparent SOCKS5 routing + 24/7 monitor with fallback

  proxy                 set up primary + fallback, enable routing, start monitor
  proxy off             disable routing and stop the monitor
  proxy status          routing / monitor state and external IP
  proxy stats           connection health, uptime and downtime statistics
  proxy monitor         live full-screen dashboard (attach if daemon is running)
  proxy watch           one-line live ticker, safe in any terminal tab
  proxy test            probe primary and fallback right now
  proxy profiles        show saved endpoints (passwords masked)
  proxy logs [-f]       failover / drop event log
  proxy stealth on|off|status   kill switch + IPv6 block + tunneled DNS
  proxy leak            verify no leaks (DNS, IPv6, UDP, kill switch)
  proxy version         print the version
  proxy install         symlink to /usr/local/bin/proxy + enable boot monitor
  proxy service X       install | remove | status | restart

Connection states:
  CONNECTED     health probes are passing
  UNSTABLE      a probe failed; waiting for the fail threshold
  FAILOVER      the backup proxy is carrying traffic
  DISCONNECTED  neither endpoint is usable
  RECOVERED     the primary just came back (displayed briefly)

Monitor tunables (env vars):
  PROXY_CHECK_INTERVAL  seconds between probes        (default 3)
  PROXY_FAIL_THRESHOLD  fails before failover         (default 2)
  PROXY_RECOVER_INTERVAL seconds between primary retries while on fallback (60)
  PROXY_PROBE_TIMEOUT   per-probe timeout in seconds  (default 8)
  PROXY_RECOVERED_HOLD  seconds RECOVERED stays shown (default 10)

Stealth tunables (env vars):
  PROXY_STEALTH         1 = total stealth by default at setup (default 1)
  PROXY_KILLSWITCH      1 = drop all non-proxy egress (default 1)
  PROXY_ALLOW_LAN       1 = let RFC1918/LAN traffic bypass (default 1)
  PROXY_ALLOW_ICMP      1 = permit ping, leaks real IP      (default 0)
  PROXY_ALLOW_ESTABLISHED 1 = keep pre-existing TCP sessions (default 0)
  PROXY_KS_FORWARD      1 = also block container/VM egress  (default 1)
  PROXY_DNS_MODE        auto | dot | tcp53 | off      (default auto)
  PROXY_DOT_SERVERS     DoT resolvers (default Cloudflare + Quad9)
  PROXY_DNS53_SERVERS   TCP/53 fallback resolvers     (default 1.1.1.1 9.9.9.9)
EOF
}

ask() {  # prompt default -> echoes value
    local prompt=$1 def=${2:-} reply
    if [[ -n $def ]]; then
        read -rp "  ${prompt} [${def}]: " reply
    else
        read -rp "  ${prompt}: " reply
    fi
    printf '%s' "${reply:-$def}"
}

ask_secret() {  # prompt default(empty) -> echoes value
    local prompt=$1 def=${2:-} reply
    if [[ -n $def ]]; then
        read -rsp "  ${prompt} [keep current]: " reply; echo
    else
        read -rsp "  ${prompt}: " reply; echo
    fi
    printf '%s' "${reply:-$def}"
}

validate_profile() {  # which label
    local w=$1 label=$2
    local host port type user pass var
    host=$(profile_get "$w" HOST)
    [[ -z $host ]] && return 0            # absent profile is allowed (fallback)
    [[ $host =~ [[:space:]] ]] && die "$label: host must not contain spaces"
    port=$(profile_get "$w" PORT)
    is_num "$port" && (( port >= 1 && port <= 65535 )) \
        || die "$label: port must be 1-65535 (got '$port')"
    type=$(profile_get "$w" TYPE)
    case $type in
        socks5|socks4|http-connect|http-relay) ;;
        *) die "$label: unsupported protocol '$type'" ;;
    esac
    user=$(profile_get "$w" USER)
    pass=$(profile_get "$w" PASS)
    [[ $user == *$'\n'* || $pass == *$'\n'* ]] && die "$label: credentials cannot contain newlines"
    return 0
}

cmd_setup() {

    local old_primary_host="" old_fallback_host=""
    if load_profiles; then
        old_primary_host=${PRIMARY_HOST:-}
        old_fallback_host=${FALLBACK_HOST:-}
    fi

    info "=== proxy setup ==="
    info

    info "── primary endpoint ─────────────────────────────"
    PRIMARY_HOST=$(ask "host (domain or IP)" "$old_primary_host")
    [[ -z $PRIMARY_HOST ]] && die "primary host is required"
    PRIMARY_PORT=$(ask "port" "${PRIMARY_PORT:-1080}")
    PRIMARY_TYPE=$(ask "protocol (socks5/socks4/http-connect/http-relay)" "${PRIMARY_TYPE:-socks5}")
    PRIMARY_USER=$(ask "username" "${PRIMARY_USER:-}")
    PRIMARY_PASS=$(ask_secret "password" "${PRIMARY_PASS:-}")

    info
    info "── fallback endpoint (press Enter on host to skip, '-' to remove) ──"
    FALLBACK_HOST=$(ask "host (domain or IP)" "$old_fallback_host")
    [[ $FALLBACK_HOST == "-" ]] && FALLBACK_HOST=""
    if [[ -n $FALLBACK_HOST ]]; then
        FALLBACK_PORT=$(ask "port" "${FALLBACK_PORT:-1080}")
        FALLBACK_TYPE=$(ask "protocol" "${FALLBACK_TYPE:-${PRIMARY_TYPE}}")
        FALLBACK_USER=$(ask "username" "${FALLBACK_USER:-}")
        FALLBACK_PASS=$(ask_secret "password" "${FALLBACK_PASS:-}")
    else
        FALLBACK_HOST=""; FALLBACK_PORT=""; FALLBACK_TYPE=""
        FALLBACK_USER=""; FALLBACK_PASS=""
        info "  (no fallback - monitor will report drops only)"
    fi

    validate_profile primary "primary"
    validate_profile fallback "fallback"

    PRIMARY_IP=$(resolve_ip "$PRIMARY_HOST") \
        || die "cannot resolve primary host '$PRIMARY_HOST' (if stealth is armed and the tunnel is down: proxy stealth off)"
    FALLBACK_IP=""
    if [[ -n $FALLBACK_HOST ]]; then
        FALLBACK_IP=$(resolve_ip "$FALLBACK_HOST") \
            || die "cannot resolve fallback host '$FALLBACK_HOST' (if stealth is armed and the tunnel is down: proxy stealth off)"
    fi

    local DO_STEALTH="${PROXY_STEALTH:-}"
    if [[ -z $DO_STEALTH ]]; then
        if [[ -t 0 ]]; then
            local st
            info
            read -rp "  Total stealth: kill switch + IPv6 block + DNS via tunnel? [Y/n]: " st
            case ${st:-Y} in n|N|no|NO) DO_STEALTH=0 ;; *) DO_STEALTH=1 ;; esac
        else
            DO_STEALTH=1
        fi
    fi

    if ! command -v redsocks >/dev/null 2>&1; then
        info
        info "Installing redsocks..."
        apt-get update -qq
        apt-get install -y -qq redsocks || die "could not install redsocks"
    fi

    save_profiles
    info
    info "Profiles saved to $PROFILES (mode 600)."

    stop_monitor
    info "Bringing up primary tunnel..."

    apply_profile primary || die "could not start redsocks with primary endpoint"
    local pip fip
    pip=$(resolve_for primary) || die "cannot resolve primary endpoint"
    fip=$(resolve_for fallback 2>/dev/null || true)
    rebuild_chain "$pip" "$fip" || die "could not install iptables rules"

    if (( DO_STEALTH )); then
        info "Arming total stealth (kill switch + tunneled DNS)..."
        if stealth_apply; then
            S_STEALTH=on
            S_DNS=${STEALTH_DNS_MODE:--}
            if [[ ${STEALTH_DNS_MODE:-off} == off ]]; then
                info "note: no DNS transport got through the proxy; DNS now fails closed."
                info "      pick one that the proxy allows: PROXY_DNS_MODE=dot|tcp53"
            fi
            log_event "stealth enabled (killswitch=${KILLSWITCH}, dns=${S_DNS})"
        else
            S_STEALTH=off; S_DNS=-
            info "warning: stealth setup failed; routing is up but leak protection is off."
            info "         fix with: proxy stealth on"
        fi
    else
        stealth_remove >/dev/null 2>&1 || true
        S_STEALTH=off; S_DNS=-
        log_event "stealth disabled by request"
    fi

    S_SINCE=$(date +%s)
    S_UPDATED=$S_SINCE
    S_STATE="ACTIVE"
    S_DISPLAY="CONNECTED"
    sync_counters_from_status
    write_status

    start_monitor
    log_event "routing enabled via ${PRIMARY_TYPE}://${PRIMARY_HOST}:${PRIMARY_PORT} (fallback: ${FALLBACK_HOST:-none})"

    info
    info "Tunnel: 127.0.0.1:${LOCAL_PORT} -> ${PRIMARY_TYPE}://${PRIMARY_HOST}:${PRIMARY_PORT}"
    if [[ -n $FALLBACK_HOST ]]; then
        info "Fallback: ${FALLBACK_TYPE}://${FALLBACK_HOST}:${FALLBACK_PORT} (auto-engaged after ${FAIL_THRESHOLD} failed probes)"
    fi
    info
    cmd_status
    info
    info "Monitor is running in the background, probing every ${CHECK_INTERVAL}s."
    info "Open a second terminal tab and run:  ${C_B}proxy monitor${C_RST}"
    info "One-line ticker in any tab:           ${C_B}proxy watch${C_RST}"
}

cmd_off() {
    stop_monitor
    systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
    stealth_remove
    disable_routing
    S_STEALTH=off; S_DNS="-"
    write_stopped_status
    log_event "routing disabled"
    info "Proxy routing disabled. Traffic is now direct."
}

cmd_status() {
    local state="DISABLED" now dstate dcolor since started
    routing_enabled && state="ENABLED"
    now=$(date +%s)

    info "Routing:   $state"
    if monitor_running; then
        info "Monitor:   running (pid $(cat "$PID_FILE" 2>/dev/null || echo '?'))"
    else
        info "Monitor:   stopped"
    fi

    if read_status; then
        dstate=$(effective_display "${ST[state]:-STOPPED}" "${ST[recovered_until]:-0}" "$now")
        dcolor=$(display_color "$dstate")
        info "Status:    ${dcolor}● ${dstate}${C_RST}  (${ST[active]:--})"
        info "Endpoint:  ${ST[endpoint]:--}"
        [[ -n ${ST[exitip]:-} && ${ST[exitip]:-} != - ]] && info "Exit IP:   ${ST[exitip]:-}"
        info "Latency:   $(fmt_ms "${ST[lat]:-}")"
        since=${ST[since]:-0}; started=${ST[started]:-0}
        is_num "$since" || since=0
        is_num "$started" || started=0
        case ${ST[state]:-STOPPED} in STOPPED|DROPPED) since=0 ;; esac
        (( since > 0 )) && info "Uptime:    $(fmt_dur $((now-since)))"
        (( started > 0 )) && info "Monitor:   up $(fmt_dur $((now-started))) · every ${ST[interval]:-$CHECK_INTERVAL}s"
        info "Checks:    $(fmt_num "${ST[ok_checks]:-0}") ok · $(fmt_num "${ST[fail_checks]:-0}") failed · ${ST[fails]:-0} consecutive"
        info "Failover:  $(fmt_num "${ST[disconnects]:-0}") disconnects · $(fmt_num "${ST[reconnects]:-0}") reconnects"
        info "Stealth:   ${ST[stealth]:-off}  ${ST[dns]:--}"
        if [[ ${ST[stealth]:-off} == on ]]; then
            stealth_read_marker || true
            local ks=OFF v6=NOT_BLOCKED
            iptables -C OUTPUT -j "$KS_CHAIN" >/dev/null 2>&1 && ks=ON
            if command -v ip6tables >/dev/null 2>&1 \
               && ip6tables -C OUTPUT -j "$V6_CHAIN" >/dev/null 2>&1; then
                v6=BLOCKED
            fi
            info "           killswitch $ks · IPv6 $v6 · LAN ${STEALTH_LAN:-$ALLOW_LAN} · ICMP ${STEALTH_ICMP:-$ALLOW_ICMP}"
        fi
        [[ -n ${ST[last_event]:-} && ${ST[last_event]:-} != - ]] && info "Last:      ${ST[last_event]:-}"
    fi

    if [[ $state == ENABLED ]]; then
        printf 'External IP: '
        curl -s --noproxy '*' --max-time 10 https://api.ipify.org || printf 'unavailable'
        printf '\n'
    fi
}

cmd_stats() {
    if [[ ${1:-} == reset ]]; then
        MON_OK=0; MON_FAILCHK=0; MON_DISCONNECTS=0; MON_RECONNECTS=0
        MON_TOTAL_UP=0; MON_TOTAL_DOWN=0; MON_LONGEST=0
        MON_LAST_OK=0; MON_LAST_DOWN=0
        stats_save
        info "Connection statistics reset."
        return 0
    fi
    read_status || { info "no statistics yet (start the monitor with: proxy)"; return 0; }
    local now; now=$(date +%s)
    local ok=${ST[last_ok_ts]:-0} dn=${ST[last_down_ts]:-0}
    info "Proxy Guard connection statistics"
    info "-------------------------------------------------"
    info "  State               $(effective_display "${ST[state]:-STOPPED}" "${ST[recovered_until]:-0}" "$now")"
    info "  Active endpoint     ${ST[active]:--}  (${ST[endpoint]:--})"
    info "  Successful checks   $(fmt_num "${ST[ok_checks]:-0}")"
    info "  Failed checks       $(fmt_num "${ST[fail_checks]:-0}")"
    info "  Disconnects         $(fmt_num "${ST[disconnects]:-0}")"
    info "  Reconnects          $(fmt_num "${ST[reconnects]:-0}")"
    info "  Total uptime        $(fmt_dur "${ST[total_up]:-0}")"
    info "  Total downtime      $(fmt_dur "${ST[total_down]:-0}")"
    info "  Longest connection  $(fmt_dur "${ST[longest]:-0}")"
    if is_num "$ok" && (( ok > 0 )); then
        info "  Last healthy check  $(date -d "@$ok" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf '%s' '-')"
    else
        info "  Last healthy check  Never"
    fi
    if is_num "$dn" && (( dn > 0 )); then
        info "  Last disconnection  $(date -d "@$dn" '+%Y-%m-%d %H:%M:%S' 2>/dev/null || printf '%s' '-')"
    else
        info "  Last disconnection  Never"
    fi
}

cmd_stealth() {
    local action=${1:-status}
    case $action in
        on)
            routing_enabled || die "enable routing first: run 'proxy'"
            load_profiles || die "no profiles saved yet (run: proxy)"
            info "Arming total stealth..."
            stealth_apply || die "stealth apply failed"
            if [[ ${STEALTH_DNS_MODE:-off} == off ]]; then
                info "warning: no DNS transport worked; resolution now fails closed."
            fi
            S_STEALTH=on; S_DNS=${STEALTH_DNS_MODE:--}; S_UPDATED=$(date +%s)
            sync_counters_from_status
            write_status
            log_event "stealth enabled (dns=${STEALTH_DNS_MODE:-off})"
            info "Stealth ON  (killswitch=${KILLSWITCH}, ipv6=blocked, dns=${STEALTH_DNS_MODE:-off})"
            (( ALLOW_EST )) || info "note: pre-existing direct connections were cut (strict mode)."
            ;;
        off)
            stealth_remove
            S_STEALTH=off; S_DNS="-"; S_UPDATED=$(date +%s)
            sync_counters_from_status
            write_status
            log_event "stealth disabled"
            info "Stealth OFF. Kill switch, IPv6 block and DNS tunneling removed."
            ;;
        status|"")
            if stealth_enabled; then
                stealth_read_marker || true
                info "Stealth:    ON"
                info "DNS:        ${STEALTH_DNS_MODE:-?}"
                if [[ ${STEALTH_KS:-1} != 1 ]]; then
                    info "Killswitch: disabled by config"
                elif iptables -C OUTPUT -j "$KS_CHAIN" >/dev/null 2>&1; then
                    info "Killswitch: ACTIVE"
                else
                    info "Killswitch: MISSING (run: proxy stealth on)"
                fi
                if command -v ip6tables >/dev/null 2>&1 && ip6tables -C OUTPUT -j "$V6_CHAIN" >/dev/null 2>&1; then
                    info "IPv6:       BLOCKED"
                else
                    info "IPv6:       NOT BLOCKED"
                fi
                info "Policy:     LAN ${STEALTH_LAN} · ICMP ${STEALTH_ICMP} · established ${STEALTH_EST} · forward ${STEALTH_FWD}"
            else
                info "Stealth:    OFF"
            fi
            ;;
        *) die "usage: proxy stealth on|off|status" ;;
    esac
}

cmd_leak() {
    local problems=0 ip st=off
    info "leak check"
    info "-------------------------------------------------------------"
    if routing_enabled; then
        info "  tunnel chain    : present"
    else
        info "  tunnel chain    : MISSING"; problems=$((problems+1))
    fi
    if stealth_enabled; then
        st=on
        stealth_read_marker || true
    fi
    info "  stealth mode    : $st"
    if [[ $st == on ]]; then
        if [[ ${STEALTH_KS:-1} != 1 ]]; then
            info "  kill switch     : disabled by config"
        elif iptables -C OUTPUT -j "$KS_CHAIN" >/dev/null 2>&1; then
            info "  kill switch     : ACTIVE"
        else
            info "  kill switch     : OFF"; problems=$((problems+1))
        fi
        if command -v ip6tables >/dev/null 2>&1 && ip6tables -C OUTPUT -j "$V6_CHAIN" >/dev/null 2>&1; then
            info "  IPv6 egress     : BLOCKED"
        else
            info "  IPv6 egress     : NOT BLOCKED"; problems=$((problems+1))
        fi
        info "  DNS mode        : ${STEALTH_DNS_MODE:-off}"
    fi
    if timeout 6 resolvectl query --legend=no example.com >/dev/null 2>&1; then
        info "  DNS resolution  : OK"
    else
        info "  DNS resolution  : FAILED"; problems=$((problems+1))
    fi
    if [[ $st == on ]] && command -v dig >/dev/null 2>&1; then
        if timeout 4 dig +time=2 +tries=1 @9.9.9.9 example.com >/dev/null 2>&1; then
            info "  direct UDP DNS  : REACHABLE (LEAK)"; problems=$((problems+1))
        else
            info "  direct UDP DNS  : blocked"
        fi
    fi
    if [[ $st == on ]] && command -v ping >/dev/null 2>&1; then
        if timeout 4 ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; then
            if [[ ${STEALTH_ICMP:-0} == 1 ]]; then
                info "  direct ICMP     : allowed by config"
            else
                info "  direct ICMP     : REACHABLE (LEAK)"; problems=$((problems+1))
            fi
        else
            info "  direct ICMP     : blocked"
        fi
    fi
    ip=$(curl -s --noproxy '*' --max-time 8 "$EXITIP_URL" 2>/dev/null || true)
    if [[ -n $ip ]]; then
        info "  egress IP       : $ip"
    else
        info "  egress IP       : unavailable (fail-closed or tunnel down)"
        problems=$((problems+1))
    fi
    info "-------------------------------------------------------------"
    if (( problems == 0 )); then
        if [[ $st == on ]]; then
            info "result: no leaks detected"
        else
            info "result: routing is up but stealth is OFF - traffic is NOT leak-protected"
        fi
    else
        info "result: ${problems} issue(s) - see above"
    fi
}

cmd_monitor() {
    if monitor_running; then
        trap 'printf "\033[0m"; exit 0' INT TERM
        while :; do
            render_dashboard
            sleep 1
        done
    fi
    monitor_loop 1
}

cmd_watch() {
    if [[ ! -t 1 ]]; then
        while :; do
            read_status || true
            printf '%s %s %s fails=%s ok=%s\n' \
                "$(effective_display "${ST[state]:-STOPPED}" "${ST[recovered_until]:-0}" "$(date +%s)")" \
                "${ST[endpoint]:--}" "$(fmt_ms "${ST[lat]:-}")" \
                "${ST[fails]:-0}" "${ST[ok_checks]:-0}"
            sleep 1
        done
    fi
    trap 'printf "\n"; exit 0' INT TERM
    while :; do
        read_status || true
        local now color state active up
        now=$(date +%s)
        state=$(effective_display "${ST[state]:-STOPPED}" "${ST[recovered_until]:-0}" "$now")
        color=$(display_color "$state")
        case ${ST[active]:--} in
            Primary) active="primary" ;;
            Backup)  active="backup" ;;
            *)       active="-" ;;
        esac
        up=$(( now - ${ST[since]:-0} ))
        (( up < 0 )) && up=0
        case ${ST[state]:-STOPPED} in STOPPED|DROPPED) up=0 ;; esac
        printf '\r\033[K%s●%s %s%-12s%s %-7s %-32s %7s  up %-14s fails=%s  %s' \
            "$color" "$C_RST" "$color" "$state" "$C_RST" \
            "$active" "${ST[endpoint]:--}" "$(fmt_ms "${ST[lat]:-}")" \
            "$(fmt_dur "$up")" "${ST[fails]:-0}" "$(date +%H:%M:%S)"
        sleep 1
    done
}

cmd_logs() {
    local follow=${1:-}
    [[ -r $EVENT_LOG ]] || { info "no events logged yet"; return 0; }
    if [[ $follow == -f || $follow == --follow ]]; then
        tail -n 50 -f "$EVENT_LOG"
    else
        tail -n 50 "$EVENT_LOG"
    fi
}

cmd_profiles() {
    load_profiles || die "no profiles saved yet (run: proxy)"
    local w host port type user pass masked_user masked_pw
    for w in primary fallback; do
        host=$(profile_get "$w" HOST)
        if [[ -z $host ]]; then
            info "$(printf '%-8s' "$w")  (not configured)"
            continue
        fi
        port=$(profile_get "$w" PORT)
        type=$(profile_get "$w" TYPE)
        user=$(profile_get "$w" USER)
        pass=$(profile_get "$w" PASS)
        if [[ -n $user ]]; then masked_user="${user:0:2}***"; else masked_user="(none)"; fi
        if [[ -n $pass ]]; then masked_pw="********"; else masked_pw="(none)"; fi
        info "$(printf '%-8s' "$w")  ${type}://${host}:${port}  user=${masked_user}  pass=${masked_pw}"
    done
}

cmd_test() {
    load_profiles || die "no profiles saved yet (run: proxy)"
    local w host
    for w in primary fallback; do
        host=$(profile_get "$w" HOST)
        if [[ -z $host ]]; then
            printf '%-8s  (not configured)\n' "$w"; continue
        fi
        local ep; ep="$(profile_get "$w" TYPE)://${host}:$(profile_get "$w" PORT)"
        if probe_profile "$w"; then
            printf '%s%-8s%s  %-40s  %sOK%s  %s\n' "$C_B" "$w" "$C_RST" "$ep" \
                "$C_GRN" "$C_RST" "$(fmt_ms "$PROBE_LAT")"
        else
            printf '%s%-8s%s  %-40s  %sFAIL%s\n' "$C_B" "$w" "$C_RST" "$ep" "$C_RED" "$C_RST"
        fi
    done
}

# Install this script as the system-wide `proxy` command and enable the
# boot-time monitor. Run once: sudo ./proxy.sh install
cmd_selfinstall() {
    if [[ $SELF == /usr/bin/proxy || -f $PACKAGED_UNIT ]]; then
        info "proxy-guard is installed and managed by the Debian package."
        info "Configure and start it with:  sudo proxy"
        info "Update it with:               sudo apt install --only-upgrade proxy-guard"
        return 0
    fi
    local target=/usr/local/bin/proxy
    chmod +x "$SELF" 2>/dev/null || true
    if [[ $SELF != "$target" ]]; then
        ln -sf "$SELF" "$target" || die "could not create $target"
        info "Installed $target -> $SELF"
    else
        info "Already installed at $target"
    fi
    if load_profiles; then
        cmd_service install
    else
        info "No profiles yet - the boot monitor will be enabled after you run 'proxy' once."
    fi
    info
    info "Done. The 'proxy' command now runs this version."
    info "Monitor unit: ${SERVICE_NAME}.service (starts at boot)"
}

cmd_service() {
    local action=${1:-status}
    case $action in
        install|enable)
            install_service || die "systemd not available"
            info "Installed and started ${SERVICE_NAME}.service"
            ;;
        remove|uninstall)
            systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
            systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
            if [[ -f $PACKAGED_UNIT ]]; then
                info "Unit ${SERVICE_NAME}.service is shipped by the proxy-guard package;"
                info "it was stopped and disabled but not deleted (dpkg owns it)."
            else
                rm -f "$UNIT_FILE"
                info "Removed ${SERVICE_NAME}.service"
            fi
            systemctl daemon-reload >/dev/null 2>&1 || true
            ;;
        restart)
            systemctl restart "$SERVICE_NAME" || die "restart failed"
            info "Restarted ${SERVICE_NAME}.service"
            ;;
        status)
            systemctl status "$SERVICE_NAME" --no-pager 2>&1 | head -20 || true
            ;;
        *)
            die "usage: proxy service install|remove|restart|status"
            ;;
    esac
}

# ---------------------------------------------------------------- dispatch --
# Best-effort teardown used by the Debian prerm so removing the package never
# leaves a fail-closed firewall or a running monitor behind.
cmd_cleanup() {
    stop_monitor
    stealth_remove
    disable_routing
    rm -f "$STEALTH_MARKER" 2>/dev/null || true
    write_stopped_status
    return 0
}

main() {
    # Commands that need root: re-exec once, preserving the original arguments.
    case "${1:-}" in
        ""|on|connect|start|off|disconnect|stop|monitor|dash|dashboard|status|stats|statistics|profiles|test|probe|service|stealth|leak|install|self-install)
            need_root "$@" ;;
    esac

    case "${1:-}" in
        "")                cmd_setup ;;
        on|connect|start)  cmd_setup ;;
        off|disconnect|stop) cmd_off ;;
        status)            cmd_status ;;
        stats|statistics)  cmd_stats "${2:-}" ;;
        monitor|dash|dashboard) cmd_monitor ;;
        watch|ticker)      cmd_watch ;;
        logs|log)          cmd_logs "${2:-}" ;;
        profiles)          cmd_profiles ;;
        test|probe)        cmd_test ;;
        stealth)           cmd_stealth "${2:-status}" ;;
        leak)              cmd_leak ;;
        install|self-install) cmd_selfinstall ;;
        service)           shift; cmd_service "${1:-status}" ;;
        version|-V|--version) info "proxy-guard $VERSION" ;;
        __monitor)         monitor_loop 0 ;;
        __render)          read_status || true; render_dashboard ;;
        __cleanup)         cmd_cleanup ;;
        help|-h|--help)    cmd_help ;;
        *)                 printf 'unknown command: %s\n\n' "$1"; cmd_help; exit 2 ;;
    esac
}

# Sourcing with PROXY_LIB_ONLY=1 exposes the helpers to the test-suite without
# running the command dispatcher.
if [[ ${PROXY_LIB_ONLY:-0} != 1 ]]; then
    main "$@"
fi
