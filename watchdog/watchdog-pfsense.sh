#!/usr/bin/env sh
# =============================================================================
# watchdog-pfsense.sh — continuous monitoring for pfSense
# =============================================================================
# Polls every INTERVAL seconds for changes to:
#   - /cf/conf/config.xml (the pfSense config — any change is significant)
#   - /etc/ssh/sshd_config
#   - /etc/passwd (new accounts)
#   - /etc/hosts
#   - Active listening ports (sockstat)
#   - New active pf rules vs baseline
#   - Auth log failed login spike
#
# USAGE:
#   nohup sh watchdog-pfsense.sh &     # background
#   sh watchdog-pfsense.sh --once      # single check + exit
#   INTERVAL=20 sh watchdog-pfsense.sh &
#
# OUTPUT:
#   ~/.rrintel/watchdog-pfsense-<host>.log
#   ~/.rrintel/ALERTS.log
#
# STOP:   kill $(cat ~/.rrintel/watchdog-pfsense.pid)
# =============================================================================

ONCE=0
case "${1:-}" in --once|-1) ONCE=1 ;; esac

INTERVAL="${INTERVAL:-30}"
FAILTHRESH="${FAILTHRESH:-10}"

WORKDIR="${HOME}/.rrintel"
mkdir -p "$WORKDIR" 2>/dev/null || true
chmod 700 "$WORKDIR"

HOST=$(hostname)
LOG="${WORKDIR}/watchdog-pfsense-${HOST}.log"
ALERTS="${WORKDIR}/ALERTS.log"
STATE="${WORKDIR}/watchdog-state"
mkdir -p "$STATE"

echo $$ > "${WORKDIR}/watchdog-pfsense.pid"

ts()    { date -u +%Y-%m-%dT%H:%M:%SZ; }
log()   { printf '[%s] %s\n' "$(ts)" "$*" | tee -a "$LOG"; }
alert() { printf '[%s] ALERT: %s\n' "$(ts)" "$*" | tee -a "$LOG" | tee -a "$ALERTS"; }

# ---------------------------------------------------------------------------
# Key files to watch
# ---------------------------------------------------------------------------
WATCH_FILES="
/cf/conf/config.xml
/etc/ssh/sshd_config
/etc/passwd
/etc/group
/etc/hosts
/etc/crontab
"

# ---------------------------------------------------------------------------
# Build checksums for watched files
# ---------------------------------------------------------------------------
checksum() {
    f=$1
    [ -f "$f" ] || return
    sha256 -q "$f" 2>/dev/null || md5 -q "$f" 2>/dev/null || echo "nosum"
}

key_of() {
    printf '%s' "$1" | tr '/' '_'
}

init_baseline() {
    log "WATCHDOG START — interval=${INTERVAL}s, host=$HOST"

    for f in $WATCH_FILES; do
        [ -f "$f" ] || continue
        k=$(key_of "$f")
        checksum "$f" > "${STATE}/${k}.sum"
    done

    # Port baseline
    sockstat -l 2>/dev/null | awk 'NR>1{print $5":"$6}' | sort > "${STATE}/ports.baseline"

    # User baseline
    awk -F: '{print $1":"$3}' /etc/passwd | sort > "${STATE}/users.baseline"

    # pf rules baseline (md5 of the ruleset)
    pfctl -sr 2>/dev/null | md5 -q 2>/dev/null > "${STATE}/pfrules.baseline"

    log "Baseline captured. Monitoring started."
}

# ---------------------------------------------------------------------------
# Check file changes
# ---------------------------------------------------------------------------
check_files() {
    for f in $WATCH_FILES; do
        [ -f "$f" ] || continue
        k=$(key_of "$f")
        old="${STATE}/${k}.sum"
        cur=$(checksum "$f")
        if [ -f "$old" ]; then
            prev=$(cat "$old")
            if [ "$cur" != "$prev" ]; then
                alert "FILE CHANGED: $f"
                printf '%s\n' "$cur" > "$old"
            fi
        else
            printf '%s\n' "$cur" > "$old"
        fi
    done
}

# ---------------------------------------------------------------------------
# Check for new listening ports
# ---------------------------------------------------------------------------
check_ports() {
    sockstat -l 2>/dev/null | awk 'NR>1{print $5":"$6}' | sort > "${STATE}/ports.current"
    new=$(comm -13 "${STATE}/ports.baseline" "${STATE}/ports.current" 2>/dev/null)
    if [ -n "$new" ]; then
        alert "NEW LISTENING PORT(S): $(printf '%s' "$new" | tr '\n' ' ')"
        cp "${STATE}/ports.current" "${STATE}/ports.baseline"
    fi
}

# ---------------------------------------------------------------------------
# Check for new user accounts
# ---------------------------------------------------------------------------
check_users() {
    awk -F: '{print $1":"$3}' /etc/passwd | sort > "${STATE}/users.current"
    new=$(comm -13 "${STATE}/users.baseline" "${STATE}/users.current" 2>/dev/null)
    if [ -n "$new" ]; then
        alert "NEW USER ACCOUNT(S): $(printf '%s' "$new" | tr '\n' ' ')"
        cp "${STATE}/users.current" "${STATE}/users.baseline"
    fi
    # UID 0 check
    uid0=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd 2>/dev/null)
    [ -n "$uid0" ] && alert "UID-0 ACCOUNT (not root): $uid0"
}

# ---------------------------------------------------------------------------
# Check pf ruleset changes
# ---------------------------------------------------------------------------
check_pf() {
    cur=$(pfctl -sr 2>/dev/null | md5 -q 2>/dev/null)
    prev="${STATE}/pfrules.baseline"
    if [ -f "$prev" ] && [ "$cur" != "$(cat "$prev")" ]; then
        alert "PF RULESET CHANGED"
        printf '%s\n' "$cur" > "$prev"
    fi
}

# ---------------------------------------------------------------------------
# Check auth log for failed login spike
# ---------------------------------------------------------------------------
check_auth() {
    count=$(tail -500 /var/log/auth.log 2>/dev/null | grep -c 'Failed\|Invalid' 2>/dev/null || echo 0)
    if [ "${count:-0}" -gt "$FAILTHRESH" ]; then
        alert "AUTH: ${count} recent failed logins in /var/log/auth.log (threshold: $FAILTHRESH)"
    fi
}

# ===========================================================================
# MAIN LOOP
# ===========================================================================
init_baseline

while true; do
    check_files
    check_ports
    check_users
    check_pf
    check_auth

    [ "$ONCE" = "1" ] && { log "WATCHDOG --once complete"; break; }
    sleep "$INTERVAL"
done
