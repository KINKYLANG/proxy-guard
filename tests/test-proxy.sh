#!/usr/bin/env bash
# =============================================================================
#  test-proxy.sh - unit and packaging tests for Proxy Guard
#
#  Run from the source tree:  bash tests/test-proxy.sh
#  Requires only bash, coreutils and the Debian packaging files.
# =============================================================================
set -uo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
TMP=$(mktemp -d "${TMPDIR:-/tmp}/proxy-guard-test.XXXXXX")
trap 'rm -rf "$TMP"' EXIT

export PROXY_LIB_ONLY=1
export PROXY_STATE_DIR="$TMP/state"
export PROXY_PROFILES="$TMP/etc/profiles.conf"
export PROXY_CONF="$TMP/etc/redsocks.conf"
export PROXY_CHECK_INTERVAL=3
export PROXY_FAIL_THRESHOLD=2

# shellcheck source=/dev/null
. "$ROOT/proxy.sh"

# Keep the state-machine tests side-effect free.
notify() { :; }
log_event_lvl() { TEST_LAST_EVENT="$1: $2"; }
TEST_LAST_EVENT=""

PASS=0
FAIL=0

ok() {
    PASS=$((PASS + 1))
    printf 'ok %d - %s\n' "$PASS" "$1"
}

not_ok() {
    FAIL=$((FAIL + 1))
    printf 'not ok %d - %s\n' "$((PASS + FAIL))" "$1"
}

check_eq() {  # description got want
    local desc=$1 got=$2 want=$3
    if [[ $got == "$want" ]]; then
        ok "$desc"
    else
        not_ok "$desc (got '$got', want '$want')"
    fi
}

check_true() {  # description command...
    local desc=$1
    shift
    if "$@" >/dev/null 2>&1; then ok "$desc"; else not_ok "$desc"; fi
}

strip_ansi() { sed $'s/\033\\[[0-9;]*m//g'; }

# --------------------------------------------------------------- helpers ----
check_eq "fmt_dur hours/minutes/seconds" "$(fmt_dur 9045)" "02h 30m 45s"
check_eq "fmt_dur days" "$(fmt_dur 90061)" "1d 01h 01m 01s"
check_eq "fmt_dur clamps negatives" "$(fmt_dur -5)" "00h 00m 00s"
check_eq "fmt_ms milliseconds" "$(fmt_ms 0.124)" "124 ms"
check_eq "fmt_ms rejects junk" "$(fmt_ms nope)" "-"
check_eq "fmt_num groups thousands" "$(fmt_num 1245)" "1,245"
check_eq "fmt_num millions" "$(fmt_num 1234567)" "1,234,567"
check_eq "fmt_num leaves small numbers" "$(fmt_num 42)" "42"
check_eq "fmt_age just now" "$(fmt_age 0)" "just now"
check_eq "fmt_age seconds" "$(fmt_age 30)" "30s ago"
check_eq "san strips newlines" "$(san $'one\ntwo')" "one two"

# ---------------------------------------------------------------- states ----
check_eq "display ACTIVE" "$(display_label ACTIVE)" "CONNECTED"
check_eq "display RETRY" "$(display_label RETRY)" "UNSTABLE"
check_eq "display FAILOVER" "$(display_label FAILOVER)" "FAILOVER"
check_eq "display DROPPED" "$(display_label DROPPED)" "DISCONNECTED"
check_eq "display unknown" "$(display_label BOGUS)" "STOPPED"
check_eq "effective RECOVERED" "$(effective_display ACTIVE 2000 1000)" "RECOVERED"
check_eq "effective expired RECOVERED" "$(effective_display ACTIVE 500 1000)" "CONNECTED"
check_eq "effective ignores other states" "$(effective_display FAILOVER 2000 1000)" "FAILOVER"

# -------------------------------------------------------------- profiles ----
PRIMARY_HOST="proxy.example"
PRIMARY_PORT=1080
PRIMARY_TYPE=socks5
PRIMARY_USER="alice"
PRIMARY_PASS='s3cr3t "quoted"'
PRIMARY_IP="203.0.113.9"
FALLBACK_HOST="backup.example"
FALLBACK_PORT=8080
FALLBACK_TYPE=http-connect
FALLBACK_USER=""
FALLBACK_PASS=""
FALLBACK_IP="198.51.100.4"

save_profiles
unset PRIMARY_HOST PRIMARY_PORT PRIMARY_TYPE PRIMARY_USER PRIMARY_PASS PRIMARY_IP \
      FALLBACK_HOST FALLBACK_PORT FALLBACK_TYPE FALLBACK_USER FALLBACK_PASS FALLBACK_IP
load_profiles
check_eq "profile host round-trip" "$(profile_get primary HOST)" "proxy.example"
check_eq "profile password round-trip" "$(profile_get primary PASS)" 's3cr3t "quoted"'
check_eq "profile fallback type" "$(profile_get fallback TYPE)" "http-connect"
check_eq "profile exists" "$(profile_exists primary && printf yes)" "yes"
check_eq "has fallback" "$(has_fallback && printf yes)" "yes"
check_eq "profiles file mode" "$(stat -c %a "$PROXY_PROFILES")" "600"

check_true "valid primary profile accepted" validate_profile primary primary
if ( validate_profile primary primary ) >/dev/null 2>&1; then
    PRIMARY_PORT=99999
    if ( validate_profile primary primary ) >/dev/null 2>&1; then
        not_ok "invalid port rejected"
    else
        ok "invalid port rejected"
    fi
    PRIMARY_PORT=1080
fi

# --------------------------------------------------------------- probing ----
cfg=$(build_proxy_cfg primary)
check_eq "curl config uses socks5-hostname" \
    "$(printf '%s\n' "$cfg" | grep -c '^socks5-hostname = "proxy.example:1080"')" "1"
check_eq "curl config carries credentials" \
    "$(printf '%s\n' "$cfg" | grep -c '^proxy-user = "alice:s3cr3t \\"quoted\\""')" "1"
check_eq "esc escapes quotes" "$(esc 'a"b')" 'a\"b'

# ---------------------------------------------------------------- stats -----
MON_OK=11; MON_FAILCHK=3; MON_DISCONNECTS=2; MON_RECONNECTS=1
MON_TOTAL_UP=500; MON_TOTAL_DOWN=20; MON_LONGEST=400
MON_LAST_OK=1700000000; MON_LAST_DOWN=1699999000
stats_save
MON_OK=0; MON_FAILCHK=0; MON_DISCONNECTS=0; MON_RECONNECTS=0
MON_TOTAL_UP=0; MON_TOTAL_DOWN=0; MON_LONGEST=0
MON_LAST_OK=0; MON_LAST_DOWN=0
stats_load
check_eq "stats ok counter" "$MON_OK" "11"
check_eq "stats disconnect counter" "$MON_DISCONNECTS" "2"
check_eq "stats longest" "$MON_LONGEST" "400"
check_eq "stats last down" "$MON_LAST_DOWN" "1699999000"

# ------------------------------------------------------- state machine ------
MON_STATE=""
MON_DISCONNECTS=0
MON_RECONNECTS=0
S_RECOVERED_UNTIL=0
monitor_set_state ACTIVE "primary endpoint healthy"
check_eq "startup is not a disconnect" "$MON_DISCONNECTS" "0"
monitor_set_state RETRY "probe failed (1/2)"
check_eq "unstable is not a disconnect" "$MON_DISCONNECTS" "0"
monitor_set_state FAILOVER "primary unreachable"
check_eq "failover counts a disconnect" "$MON_DISCONNECTS" "1"
check_eq "failover does not count a reconnect" "$MON_RECONNECTS" "0"
now=$(date +%s)
monitor_set_state ACTIVE "primary recovered"
check_eq "recovery counts a reconnect" "$MON_RECONNECTS" "1"
if (( S_RECOVERED_UNTIL > now )); then
    ok "recovery arms the RECOVERED indicator"
else
    not_ok "recovery arms the RECOVERED indicator"
fi
monitor_set_state DROPPED "both endpoints unreachable"
check_eq "drop counts a disconnect" "$MON_DISCONNECTS" "2"
monitor_set_state FAILOVER "backup restored"
check_eq "backup restore counts a reconnect" "$MON_RECONNECTS" "2"

before_disc=$MON_DISCONNECTS
before_rec=$MON_RECONNECTS
monitor_set_state RETRY "backup probe blip (1/2)"
monitor_set_state FAILOVER "backup healthy again"
check_eq "backup blip is not a disconnect" "$MON_DISCONNECTS" "$before_disc"
check_eq "backup blip is not a reconnect" "$MON_RECONNECTS" "$before_rec"

# ------------------------------------------------------------ status file ---
S_STATE=FAILOVER; S_DISPLAY=FAILOVER; S_PROFILE=fallback
S_ENDPOINT="socks5://backup.example:1080"; S_ACTIVE_LABEL=Backup
S_OK=77; S_FAILCHK=4; S_DISCONNECTS=2; S_RECONNECTS=1
S_TOTAL_UP=1234; S_TOTAL_DOWN=9; S_LONGEST=1000
S_LAST_OK_TS=1700000001; S_LAST_DOWN_TS=1699999999
S_LAST_CHECK_TS=1700000002; S_RECOVERED_UNTIL=0
write_status
read_status
check_eq "status state" "${ST[state]}" "FAILOVER"
check_eq "status display" "${ST[display]}" "FAILOVER"
check_eq "status active label" "${ST[active]}" "Backup"
check_eq "status ok checks" "${ST[ok_checks]}" "77"
check_eq "status total uptime" "${ST[total_up]}" "1234"

# ------------------------------------------------------------- dashboard ----
line=$(box_kv "STATUS" "● CONNECTED")
plain=$(printf '%s' "$line" | strip_ansi)
check_eq "dashboard line width" "${#plain}" "66"
line=$(box_kv "ENDPOINT" "socks5://a-very-long-endpoint-name-that-must-be-truncated.example:1080")
plain=$(printf '%s' "$line" | strip_ansi)
check_eq "dashboard truncates long values" "${#plain}" "66"

# ---------------------------------------------------------- end-to-end tick ---
# Five real monitor iterations with the network, redsocks and iptables stubbed:
# healthy, healthy, failure, failure (drop), recovery.
integration() {
    (
        export PROXY_STATE_DIR="$TMP/state-int"
        export PROXY_PROFILES="$TMP/etc-int/profiles.conf"
        export PROXY_CONF="$TMP/etc-int/redsocks.conf"
        export PROXY_CHECK_INTERVAL=0
        export PROXY_MONITOR_MAX_TICKS=5
        export PROXY_RECOVERED_HOLD=30
        # shellcheck source=/dev/null
        . "$ROOT/proxy.sh"
        PRIMARY_HOST=proxy.example; PRIMARY_PORT=1080; PRIMARY_TYPE=socks5
        PRIMARY_USER=""; PRIMARY_PASS=""; PRIMARY_IP=203.0.113.9
        FALLBACK_HOST=""; FALLBACK_PORT=""; FALLBACK_TYPE=""
        FALLBACK_USER=""; FALLBACK_PASS=""; FALLBACK_IP=""
        save_profiles
        apply_profile() {
            S_ENDPOINT="socks5://proxy.example:1080"
            S_HOST="proxy.example"; S_PORT=1080; S_PTYPE=socks5
            S_ACTIVE_LABEL="Primary"; S_IP=203.0.113.9
            S_SINCE=$(date +%s)
            return 0
        }
        has_fallback() { return 1; }
        probe_profile() {
            case $MON_CHECKS in
                3|4) return 1 ;;
                *) PROBE_LAT=0.05; return 0 ;;
            esac
        }
        routing_enabled() { return 0; }
        redsocks_alive() { return 0; }
        stealth_enabled() { return 1; }
        fetch_exit_ip() { printf '203.0.113.50'; }
        notify() { :; }
        monitor_loop 0
        read_status
        d=$(effective_display "${ST[state]}" "${ST[recovered_until]}" "$(date +%s)")
        printf '%s %s %s %s %s %s\n' \
            "${ST[state]}" "${ST[ok_checks]}" "${ST[fail_checks]}" \
            "${ST[disconnects]}" "${ST[reconnects]}" "$d"
    )
}

read -r i_state i_ok i_fail i_disc i_rec i_disp <<< "$(integration)"
check_eq "integration state" "$i_state" "ACTIVE"
check_eq "integration ok checks" "$i_ok" "3"
check_eq "integration failed checks" "$i_fail" "2"
check_eq "integration disconnects" "$i_disc" "1"
check_eq "integration reconnects" "$i_rec" "1"
check_eq "integration recovered display" "$i_disp" "RECOVERED"

# -------------------------------------------------------------- packaging ---
for f in \
    debian/control debian/changelog debian/rules debian/copyright \
    debian/proxy-guard.service debian/source/format \
    debian/proxy-guard.docs debian/proxy-guard.manpages \
    debian/postinst debian/prerm debian/postrm \
    man/proxy.1 LICENSE README.md; do
    if [[ -e $ROOT/$f ]]; then
        ok "packaging file exists: $f"
    else
        not_ok "packaging file exists: $f"
    fi
done

check_eq "unit runs the packaged binary" \
    "$(grep -c '^ExecStart=/usr/bin/proxy __monitor$' "$ROOT/debian/proxy-guard.service")" "1"
check_eq "unit waits for the network" \
    "$(grep -c '^After=network-online.target' "$ROOT/debian/proxy-guard.service")" "1"
check_eq "unit is conditional on configured profiles" \
    "$(grep -c '^ConditionPathExists=/etc/proxy-guard/profiles.conf$' "$ROOT/debian/proxy-guard.service")" "1"
check_eq "unit conflicts with the distro redsocks service" \
    "$(grep -c '^Conflicts=redsocks.service$' "$ROOT/debian/proxy-guard.service")" "1"
check_eq "rules install the binary as /usr/bin/proxy" \
    "$(grep -c 'install -Dm0755 proxy.sh debian/proxy-guard/usr/bin/proxy' "$ROOT/debian/rules")" "1"
check_eq "rules do not enable the unit at install time" \
    "$(grep -c 'dh_installsystemd --no-enable --no-start' "$ROOT/debian/rules")" "1"
check_eq "changelog distribution is kali-dev" \
    "$(head -1 "$ROOT/debian/changelog" | grep -c ' kali-dev;')" "1"

check_true "proxy.sh passes bash -n" bash -n "$ROOT/proxy.sh"
check_true "debian/rules is executable" test -x "$ROOT/debian/rules"
check_true "proxy.sh is executable" test -x "$ROOT/proxy.sh"
check_true "man page has a TH header" grep -q '^\.TH PROXY 1' "$ROOT/man/proxy.1"

if command -v systemd-analyze >/dev/null 2>&1; then
    if systemd-analyze verify "$ROOT/debian/proxy-guard.service" >"$TMP/unit.log" 2>&1; then
        ok "systemd unit verifies"
    else
        # systemd-analyze may complain about the missing binary in a source
        # tree; only a real unit syntax error should fail here.
        if grep -qi 'unknown key\|invalid\|syntax' "$TMP/unit.log"; then
            not_ok "systemd unit verifies ($(head -1 "$TMP/unit.log"))"
        else
            ok "systemd unit verifies (ignoring missing /usr/bin/proxy)"
        fi
    fi
fi

if command -v man >/dev/null 2>&1; then
    if MANPAGER=cat MANWIDTH=80 man --warnings -l "$ROOT/man/proxy.1" \
        >/dev/null 2>"$TMP/man.log"; then
        ok "man page renders"
    else
        not_ok "man page renders ($(head -1 "$TMP/man.log"))"
    fi
fi

# ---------------------------------------------------------------- summary ---
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
(( FAIL == 0 ))
