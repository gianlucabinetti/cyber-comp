#!/usr/bin/env sh
# =============================================================================
# triage-pfsense.sh — pfSense triage & baseline capture
# =============================================================================
# Captures a point-in-time snapshot of the pfSense firewall into
# ~/.rrintel/triage/<ts>/ — run at start of competition for baseline,
# re-run after Red Team activity to find changes.
#
# WHAT IT CAPTURES:
#   1.  System info      — pfSense version, hostname, uptime
#   2.  pf ruleset       — full active firewall rules
#   3.  Network state    — interfaces, routes, ARP, connections
#   4.  Services         — running daemons
#   5.  Users            — local accounts, SSH keys
#   6.  Cron jobs        — scheduled tasks
#   7.  Config backup    — copy of /cf/conf/config.xml (SENSITIVE)
#   8.  SSH config       — sshd_config snapshot
#   9.  Listening ports  — sockstat output
#  10.  Auth log         — recent auth events
#  11.  Checksums        — sha256 of critical files
#
# USAGE:
#   sh triage-pfsense.sh            # full capture
#   sh triage-pfsense.sh --compare  # diff vs last run
#
# NOTE: config.xml contains credentials — keep triage output secured.
# =============================================================================

COMPARE=0
case "${1:-}" in --compare) COMPARE=1 ;; esac

WORKDIR="${HOME}/.rrintel"
TS=$(date -u +%Y%m%d-%H%M%SZ)
TRIDIR="${WORKDIR}/triage/${TS}"
mkdir -p "$TRIDIR"
chmod 700 "$WORKDIR"

h() { printf '\n[%s]\n' "$1"; }
run() { "$@" 2>/dev/null || true; }

printf '=%.0s' $(seq 1 72); echo
printf '  eCitadel pfSense Triage — %s\n' "$(date -u)"
printf '  host: %s\n' "$(hostname)"
printf '  output: %s\n' "$TRIDIR"
printf '=%.0s' $(seq 1 72); echo

# =============================================================================
# 1. System info
# =============================================================================
h "SYSTEM INFO"
{
    echo "=== pfSense version ==="
    cat /etc/version 2>/dev/null
    cat /etc/version.patch 2>/dev/null

    echo "=== hostname ==="
    hostname

    echo "=== kernel / uname ==="
    uname -a

    echo "=== uptime ==="
    uptime

    echo "=== disk usage ==="
    df -h

    echo "=== memory ==="
    run sysctl hw.physmem
    run sysctl vm.stats.vm.v_free_count
} | tee "${TRIDIR}/01-sysinfo.txt"

# =============================================================================
# 2. pf firewall ruleset
# =============================================================================
h "PF RULESET"
{
    echo "=== pf rules (pfctl -sr) ==="
    pfctl -sr 2>/dev/null

    echo "=== pf nat rules ==="
    pfctl -sn 2>/dev/null

    echo "=== pf state count ==="
    pfctl -si 2>/dev/null | grep -i state

    echo "=== pf tables ==="
    pfctl -sT 2>/dev/null
    pfctl -st 2>/dev/null
} | tee "${TRIDIR}/02-firewall.txt"

# =============================================================================
# 3. Network state
# =============================================================================
h "NETWORK STATE"
{
    echo "=== interfaces ==="
    ifconfig -a

    echo "=== routes ==="
    netstat -rn

    echo "=== ARP table ==="
    arp -an

    echo "=== DHCP leases ==="
    cat /var/dhcpd/var/db/dhcpd.leases 2>/dev/null | head -100

    echo "=== DNS resolver config ==="
    cat /var/etc/resolv.conf 2>/dev/null
    cat /etc/resolv.conf 2>/dev/null

    echo "=== /etc/hosts ==="
    cat /etc/hosts
} | tee "${TRIDIR}/03-network.txt"

# =============================================================================
# 4. Services / processes
# =============================================================================
h "SERVICES & PROCESSES"
{
    echo "=== sockstat (listening ports) ==="
    sockstat -l 2>/dev/null || netstat -an | grep LISTEN

    echo "=== all connections ==="
    sockstat 2>/dev/null

    echo "=== running processes ==="
    ps auxw

    echo "=== pfSense services ==="
    /etc/rc.d/pfpkg status 2>/dev/null || true
    # List packages
    pkg info 2>/dev/null | head -60
} | tee "${TRIDIR}/04-services.txt"

# =============================================================================
# 5. Users & SSH keys
# =============================================================================
h "USERS"
{
    echo "=== /etc/passwd ==="
    cat /etc/passwd

    echo "=== /etc/group ==="
    cat /etc/group

    echo "=== users with login shell ==="
    grep -v 'nologin\|false' /etc/passwd

    echo "=== root SSH authorized_keys ==="
    cat /root/.ssh/authorized_keys 2>/dev/null || echo "(none)"

    echo "=== SSH host keys (fingerprints) ==="
    for f in /etc/ssh/ssh_host_*_key.pub; do
        [ -f "$f" ] && ssh-keygen -lf "$f" 2>/dev/null
    done

    echo "=== pfSense GUI admin users (config.xml) ==="
    grep -A5 '<user>' /cf/conf/config.xml 2>/dev/null | grep -E 'name|uid|groupname'
} | tee "${TRIDIR}/05-users.txt"

# =============================================================================
# 6. Cron jobs
# =============================================================================
h "CRON JOBS"
{
    echo "=== /etc/crontab ==="
    cat /etc/crontab 2>/dev/null

    echo "=== /var/cron/tabs/ ==="
    ls -la /var/cron/tabs/ 2>/dev/null
    for f in /var/cron/tabs/*; do
        [ -f "$f" ] && { echo "--- $f ---"; cat "$f"; }
    done
} | tee "${TRIDIR}/06-cron.txt"

# =============================================================================
# 7. Config backup (SENSITIVE)
# =============================================================================
h "CONFIG BACKUP"
if [ -f /cf/conf/config.xml ]; then
    cp /cf/conf/config.xml "${TRIDIR}/07-config.xml"
    chmod 600 "${TRIDIR}/07-config.xml"
    echo "  Backed up to ${TRIDIR}/07-config.xml (chmod 600)"
    echo "  WARNING: contains credentials — keep secured"
else
    echo "  /cf/conf/config.xml not found"
fi

# =============================================================================
# 8. SSH config snapshot
# =============================================================================
h "SSH CONFIG"
{
    echo "=== /etc/ssh/sshd_config ==="
    cat /etc/ssh/sshd_config 2>/dev/null

    echo "=== SSH daemon status ==="
    run /etc/rc.d/sshd status
} | tee "${TRIDIR}/08-sshd.txt"

# =============================================================================
# 9. Auth log
# =============================================================================
h "AUTH LOG"
{
    echo "=== /var/log/auth.log (last 200 lines) ==="
    tail -200 /var/log/auth.log 2>/dev/null

    echo "=== failed SSH attempts ==="
    grep -i 'Failed\|Invalid' /var/log/auth.log 2>/dev/null | tail -100

    echo "=== /var/log/system.log tail ==="
    tail -100 /var/log/system.log 2>/dev/null
} | tee "${TRIDIR}/09-authlog.txt"

# =============================================================================
# 10. Key file checksums
# =============================================================================
h "CHECKSUMS"
KEY_FILES="
/etc/ssh/sshd_config
/etc/passwd
/etc/group
/etc/hosts
/cf/conf/config.xml
/etc/crontab
"
{
    for f in $KEY_FILES; do
        [ -f "$f" ] && sha256 -q "$f" 2>/dev/null | awk -v f="$f" '{print $0"  "f}'
    done
} | tee "${TRIDIR}/10-checksums.txt"

# =============================================================================
# Compare mode
# =============================================================================
if [ "$COMPARE" = "1" ]; then
    PREV=$(ls -dt "${WORKDIR}/triage"/20* 2>/dev/null | grep -v "$TS" | head -1)
    if [ -n "$PREV" ] && [ -d "$PREV" ]; then
        printf '\n=== DIFF vs %s ===\n' "$PREV"
        for fname in 02-firewall.txt 03-network.txt 05-users.txt 06-cron.txt; do
            cur="${TRIDIR}/${fname}"
            prev="${PREV}/${fname}"
            [ -f "$cur" ] && [ -f "$prev" ] || continue
            echo "--- $fname ---"
            diff "$prev" "$cur" 2>/dev/null | head -40 || true
        done
    else
        echo "[compare] No previous triage run found"
    fi
fi

# =============================================================================
# Summary
# =============================================================================
printf '\n=%.0s' $(seq 1 72); echo
printf 'Triage complete: %s\n' "$TRIDIR"
ls -1 "$TRIDIR" | while read f; do
    printf '  %s\n' "$f"
done
