#!/usr/bin/env bash
# =============================================================================
# watchdog-linux.sh — continuous file + network monitoring for Debian/Fedora
# =============================================================================
# Runs in the background. Checks every INTERVAL seconds for:
#   - Changes to critical files (passwd, shadow, sudoers, sshd_config, etc.)
#   - New listening ports that weren't present at startup
#   - New user accounts
#   - New SUID binaries (every SUID_INTERVAL checks)
#   - Failed login spike (>FAILTHRESH failures in last interval)
#
# USAGE:
#   nohup bash watchdog-linux.sh &           # background
#   bash watchdog-linux.sh --once            # single check, then exit
#   INTERVAL=15 bash watchdog-linux.sh &     # check every 15s
#
# OUTPUT: ~/.rrintel/watchdog-linux-<host>.log  (appended, never rotated)
#         Alerts are also written to ~/.rrintel/ALERTS.log
#
# STOP:  kill $(cat ~/.rrintel/watchdog-linux.pid)
# =============================================================================

set -uo pipefail
LANG=C; export LANG

ONCE=0
case "${1:-}" in --once|-1) ONCE=1 ;; esac

INTERVAL="${INTERVAL:-30}"       # seconds between checks
SUID_INTERVAL="${SUID_INTERVAL:-10}"  # run SUID check every N cycles
FAILTHRESH="${FAILTHRESH:-10}"   # failed login alert threshold per interval

WORKDIR="${HOME}/.rrintel"
mkdir -p "$WORKDIR" 2>/dev/null || true
chmod 700 "$WORKDIR"

HOST=$(hostname)
LOG="${WORKDIR}/watchdog-linux-${HOST}.log"
ALERTS="${WORKDIR}/ALERTS.log"
STATEDIR="${WORKDIR}/watchdog-state"
mkdir -p "$STATEDIR"

echo $$ > "${WORKDIR}/watchdog-linux.pid"

ts()    { date -u +%Y-%m-%dT%H:%M:%SZ; }
log()   { printf '[%s] %s\n' "$(ts)" "$*" | tee -a "$LOG"; }
alert() { printf '[%s] ALERT: %s\n' "$(ts)" "$*" | tee -a "$LOG" | tee -a "$ALERTS"; }

# ---------------------------------------------------------------------------
# Files to watch — sha256 checksums stored per file
# ---------------------------------------------------------------------------
WATCH_FILES=(
    /etc/passwd
    /etc/shadow
    /etc/group
    /etc/gshadow
    /etc/sudoers
    /etc/ssh/sshd_config
    /etc/crontab
    /etc/hosts
    /etc/login.defs
    /etc/security/pwquality.conf
    /etc/security/faillock.conf
)
# Also watch everything in these dirs
WATCH_DIRS=(
    /etc/sudoers.d
    /etc/cron.d
    /etc/ssh/sshd_config.d
    /etc/systemd/system
    /etc/profile.d
)

# ---------------------------------------------------------------------------
# Build initial state
# ---------------------------------------------------------------------------
init_checksums() {
    log "WATCHDOG START — interval=${INTERVAL}s, SUID every ${SUID_INTERVAL} cycles"
    for f in "${WATCH_FILES[@]}"; do
        [ -f "$f" ] || continue
        key=$(printf '%s' "$f" | tr '/' '_')
        sha256sum "$f" 2>/dev/null > "${STATEDIR}/${key}.sum" || true
    done
    for d in "${WATCH_DIRS[@]}"; do
        [ -d "$d" ] || continue
        find "$d" -maxdepth 1 -type f | while read f; do
            key=$(printf '%s' "$f" | tr '/' '_')
            sha256sum "$f" 2>/dev/null > "${STATEDIR}/${key}.sum" || true
        done
    done

    # Initial port snapshot
    ss -tlnup 2>/dev/null | awk 'NR>1{print $5}' | sort > "${STATEDIR}/ports.baseline"

    # Initial user list
    awk -F: '{print $1":"$3}' /etc/passwd | sort > "${STATEDIR}/users.baseline"

    # Initial SUID list
    if [ "$QUICK_START" != "1" ]; then
        log "Building initial SUID baseline (may take 30s)..."
        find / -xdev -perm -4000 -type f -ls 2>/dev/null | sort > "${STATEDIR}/suid.baseline"
        log "SUID baseline: $(wc -l < "${STATEDIR}/suid.baseline") files"
    fi

    log "Baseline captured. Watching ${#WATCH_FILES[@]} files + ${#WATCH_DIRS[@]} dirs."
}

# ---------------------------------------------------------------------------
# Check file changes
# ---------------------------------------------------------------------------
check_files() {
    local changed=0
    for f in "${WATCH_FILES[@]}"; do
        [ -f "$f" ] || continue
        key=$(printf '%s' "$f" | tr '/' '_')
        old="${STATEDIR}/${key}.sum"
        cur=$(sha256sum "$f" 2>/dev/null)
        if [ -f "$old" ]; then
            if [ "$cur" != "$(cat "$old")" ]; then
                alert "FILE CHANGED: $f"
                printf '%s\n' "$cur" > "$old"
                changed=$((changed+1))
            fi
        else
            printf '%s\n' "$cur" > "$old"
        fi
    done

    for d in "${WATCH_DIRS[@]}"; do
        [ -d "$d" ] || continue
        find "$d" -maxdepth 1 -type f | while read f; do
            key=$(printf '%s' "$f" | tr '/' '_')
            old="${STATEDIR}/${key}.sum"
            cur=$(sha256sum "$f" 2>/dev/null)
            if [ -f "$old" ]; then
                if [ "$cur" != "$(cat "$old")" ]; then
                    alert "FILE CHANGED: $f"
                    printf '%s\n' "$cur" > "$old"
                fi
            else
                alert "NEW FILE: $f"
                printf '%s\n' "$cur" > "$old"
            fi
        done
    done
    return $changed
}

# ---------------------------------------------------------------------------
# Check for new listening ports
# ---------------------------------------------------------------------------
check_ports() {
    local cur_ports="${STATEDIR}/ports.current"
    ss -tlnup 2>/dev/null | awk 'NR>1{print $5}' | sort > "$cur_ports"
    new_ports=$(comm -13 "${STATEDIR}/ports.baseline" "$cur_ports" 2>/dev/null)
    if [ -n "$new_ports" ]; then
        alert "NEW LISTENING PORT(S): $(printf '%s' "$new_ports" | tr '\n' ' ')"
        # Update baseline to avoid re-alerting same port
        cp "$cur_ports" "${STATEDIR}/ports.baseline"
    fi
}

# ---------------------------------------------------------------------------
# Check for new user accounts
# ---------------------------------------------------------------------------
check_users() {
    local cur_users="${STATEDIR}/users.current"
    awk -F: '{print $1":"$3}' /etc/passwd | sort > "$cur_users"
    new_users=$(comm -13 "${STATEDIR}/users.baseline" "$cur_users" 2>/dev/null)
    if [ -n "$new_users" ]; then
        alert "NEW USER ACCOUNT(S): $(printf '%s' "$new_users" | tr '\n' ' ')"
        cp "$cur_users" "${STATEDIR}/users.baseline"
    fi
    # Also check for UID-0 accounts that weren't there before
    uid0=$(awk -F: '$3==0{print $1}' /etc/passwd | grep -v '^root$' || true)
    [ -n "$uid0" ] && alert "UID-0 ACCOUNT(S) DETECTED (not root): $uid0"
}

# ---------------------------------------------------------------------------
# Check for new SUID binaries
# ---------------------------------------------------------------------------
check_suid() {
    local cur_suid="${STATEDIR}/suid.current"
    find / -xdev -perm -4000 -type f -ls 2>/dev/null | sort > "$cur_suid"
    if [ -f "${STATEDIR}/suid.baseline" ]; then
        new_suid=$(comm -13 "${STATEDIR}/suid.baseline" "$cur_suid" 2>/dev/null)
        [ -n "$new_suid" ] && alert "NEW SUID BINARY: $(printf '%s' "$new_suid" | awk '{print $NF}' | tr '\n' ' ')"
    fi
    cp "$cur_suid" "${STATEDIR}/suid.baseline"
}

# ---------------------------------------------------------------------------
# Check failed login spike
# ---------------------------------------------------------------------------
check_auth_spike() {
    local count=0
    # Debian: /var/log/auth.log   Fedora: journalctl
    if [ -f /var/log/auth.log ]; then
        count=$(awk -v ts="$(date -d "${INTERVAL} seconds ago" '+%b %e %H:%M:%S' 2>/dev/null)" \
            'BEGIN{n=0} $0>ts && /Failed/{n++} END{print n}' /var/log/auth.log 2>/dev/null || echo 0)
    else
        count=$(journalctl -u sshd --since "${INTERVAL} seconds ago" --no-pager 2>/dev/null \
            | grep -c 'Failed\|Invalid' 2>/dev/null || echo 0)
    fi
    if [ "${count:-0}" -gt "$FAILTHRESH" ]; then
        alert "AUTH SPIKE: ${count} failed login attempts in last ${INTERVAL}s (threshold: $FAILTHRESH)"
    fi
}

# ---------------------------------------------------------------------------
# Check for suspicious processes (common Red Team tools)
# ---------------------------------------------------------------------------
check_procs() {
    local suspect=""
    SUSPECT_NAMES="ncat nc.traditional netcat socat ngrok frpc chisel pwncat meterpreter"
    for name in $SUSPECT_NAMES; do
        if pgrep -x "$name" >/dev/null 2>&1; then
            suspect="${suspect} ${name}($(pgrep -x "$name" | head -3 | tr '\n' ','))"
        fi
    done
    [ -n "$suspect" ] && alert "SUSPECT PROCESS(ES):${suspect}"

    # Check for any process running from /tmp or /dev/shm
    for pid in /proc/[0-9]*/exe; do
        target=$(readlink "$pid" 2>/dev/null || true)
        if printf '%s' "${target:-}" | grep -qE '^(/tmp|/dev/shm|/var/tmp)'; then
            alert "PROCESS FROM TEMP: PID $(basename $(dirname "$pid")) exe=$target"
        fi
    done
}

# ===========================================================================
# MAIN LOOP
# ===========================================================================
QUICK_START="${QUICK_START:-0}"
init_checksums

cycle=0
while true; do
    cycle=$((cycle+1))
    check_files
    check_ports
    check_users
    check_procs
    check_auth_spike

    # SUID check is expensive — run every SUID_INTERVAL cycles
    if [ $((cycle % SUID_INTERVAL)) -eq 0 ]; then
        log "Cycle $cycle — running SUID check..."
        check_suid
    fi

    if [ "$ONCE" = "1" ]; then
        log "WATCHDOG --once complete"
        break
    fi

    sleep "$INTERVAL"
done
