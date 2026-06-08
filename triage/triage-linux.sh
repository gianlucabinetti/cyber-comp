#!/usr/bin/env bash
# =============================================================================
# triage-linux.sh — Debian 13 / Fedora 43 triage & baseline capture
# =============================================================================
# Captures a point-in-time snapshot of the system into ~/.rrintel/triage/
# Run once at the START of competition to establish a clean baseline,
# then again after Red Team activity to compare and find persistence.
#
# WHAT IT CAPTURES:
#   1.  System info            — OS, kernel, uptime, hostname
#   2.  Users & groups         — passwd, shadow (hashes), sudoers, SSH keys
#   3.  Network state          — listening ports, connections, routes, ARP
#   4.  Running processes       — ps, open files, process tree
#   5.  Scheduled jobs          — cron, at, systemd timers
#   6.  Services               — systemd units and their states
#   7.  SUID/SGID files        — setuid/setgid binaries (persistence vector)
#   8.  World-writable files   — files/dirs writable by anyone
#   9.  Startup scripts        — rc.local, init.d, /etc/profile.d
#  10.  Logins                 — last, lastb, wtmp, auth log tail
#  11.  Package changes         — recently installed/removed packages
#  12.  AIDE check             — file integrity (if baseline exists)
#  13.  Checksums of key files — sha256 of critical config files
#
# USAGE:
#   bash triage-linux.sh                 # full capture
#   bash triage-linux.sh --quick         # skip SUID/world-writable scans
#   bash triage-linux.sh --compare       # diff current vs last triage
#
# OUTPUT: ~/.rrintel/triage/<ts>/   (each run gets its own directory)
# =============================================================================

set -uo pipefail
LANG=C; export LANG

QUICK=0; COMPARE=0
for arg in "$@"; do
    case "$arg" in
        --quick)   QUICK=1 ;;
        --compare) COMPARE=1 ;;
    esac
done

WORKDIR="${HOME}/.rrintel"
TS=$(date -u +%Y%m%d-%H%M%SZ)
TRIDIR="${WORKDIR}/triage/${TS}"
mkdir -p "$TRIDIR"
chmod 700 "$WORKDIR"

TRIAGE_LINK="${WORKDIR}/triage/latest"

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
h() { printf '\n[%s]\n' "$1" | tee -a "${TRIDIR}/triage.log"; }
run() { "$@" 2>/dev/null || true; }

banner() {
    printf '=%.0s' {1..72}; echo
    printf '  eCitadel Linux Triage — %s\n' "$(date -u)"
    printf '  host: %s | user: %s (euid %s)\n' "$(hostname)" "$(id -un)" "$(id -u)"
    printf '  output: %s\n' "$TRIDIR"
    printf '=%.0s' {1..72}; echo
}
banner | tee "${TRIDIR}/triage.log"

# ---------------------------------------------------------------------------
# 1. System info
# ---------------------------------------------------------------------------
h "SYSTEM INFO" | tee -a "${TRIDIR}/01-sysinfo.txt"
{
    echo "=== hostname ==="
    hostname -f 2>/dev/null || hostname

    echo "=== OS release ==="
    cat /etc/os-release 2>/dev/null

    echo "=== kernel ==="
    uname -a

    echo "=== uptime ==="
    uptime

    echo "=== boot time ==="
    who -b 2>/dev/null || last -1 reboot 2>/dev/null

    echo "=== disk usage ==="
    df -h

    echo "=== memory ==="
    free -h

    echo "=== block devices ==="
    lsblk 2>/dev/null

    echo "=== loaded kernel modules ==="
    lsmod | sort
} | tee "${TRIDIR}/01-sysinfo.txt"

# ---------------------------------------------------------------------------
# 2. Users & groups
# ---------------------------------------------------------------------------
h "USERS & GROUPS"
{
    echo "=== /etc/passwd ==="
    cat /etc/passwd

    echo "=== /etc/group ==="
    cat /etc/group

    echo "=== users with UID 0 (root equivalents) ==="
    awk -F: '$3==0{print}' /etc/passwd

    echo "=== users with login shell ==="
    awk -F: '$7 !~ /(nologin|false|sync|halt|shutdown)$/{print}' /etc/passwd

    echo "=== sudoers ==="
    cat /etc/sudoers 2>/dev/null
    ls -la /etc/sudoers.d/ 2>/dev/null
    for f in /etc/sudoers.d/*; do
        [ -f "$f" ] && { echo "--- $f ---"; cat "$f"; }
    done

    echo "=== shadow password hashes (root required) ==="
    if [ "$(id -u)" -eq 0 ]; then
        awk -F: '{print $1":"$2}' /etc/shadow 2>/dev/null
    else
        echo "  [skip] not root — rerun as root to capture hashes"
    fi

    echo "=== locked/expired accounts ==="
    awk -F: '$2~/^[!*]/{print $1" (locked)"}' /etc/shadow 2>/dev/null

    echo "=== SSH authorized_keys (all users) ==="
    getent passwd | awk -F: '$6!=""{print $6"/.ssh/authorized_keys"}' | while read f; do
        [ -f "$f" ] && { echo "--- $f ---"; cat "$f"; }
    done

    echo "=== /root/.ssh/ ==="
    ls -la /root/.ssh/ 2>/dev/null && cat /root/.ssh/authorized_keys 2>/dev/null

    echo "=== last password changes ==="
    run chage -l root 2>/dev/null
} | tee "${TRIDIR}/02-users.txt"

# ---------------------------------------------------------------------------
# 3. Network state
# ---------------------------------------------------------------------------
h "NETWORK STATE"
{
    echo "=== interfaces ==="
    ip addr show 2>/dev/null || ifconfig -a 2>/dev/null

    echo "=== routes ==="
    ip route show 2>/dev/null || netstat -rn 2>/dev/null

    echo "=== listening ports (TCP + UDP) ==="
    ss -tlnup 2>/dev/null || netstat -tlnup 2>/dev/null

    echo "=== established connections ==="
    ss -tnp 2>/dev/null | grep ESTAB || netstat -tnp 2>/dev/null | grep ESTAB

    echo "=== ARP table ==="
    arp -an 2>/dev/null || ip neigh 2>/dev/null

    echo "=== /etc/hosts ==="
    cat /etc/hosts

    echo "=== /etc/resolv.conf ==="
    cat /etc/resolv.conf 2>/dev/null

    echo "=== firewall rules ==="
    if command -v nft >/dev/null 2>&1; then
        nft list ruleset 2>/dev/null
    elif command -v iptables >/dev/null 2>&1; then
        iptables -L -n -v 2>/dev/null
    fi
    if command -v firewall-cmd >/dev/null 2>&1; then
        firewall-cmd --list-all 2>/dev/null
    fi
} | tee "${TRIDIR}/03-network.txt"

# ---------------------------------------------------------------------------
# 4. Running processes
# ---------------------------------------------------------------------------
h "PROCESSES"
{
    echo "=== process tree ==="
    run ps auxf

    echo "=== processes by non-root users listening on network ==="
    run ss -tlnup | grep -v 'root\|systemd\| 0.0.0.0\*'

    echo "=== processes with open network connections ==="
    run ss -tnp | awk 'NR>1'

    echo "=== open files by process (lsof summary) ==="
    run lsof -n -P -i 2>/dev/null | head -100

    echo "=== /proc/<pid>/exe for all pids ==="
    for pid in /proc/[0-9]*/exe; do
        [ -L "$pid" ] && run readlink "$pid" | sort -u
    done | sort -u | head -80
} | tee "${TRIDIR}/04-processes.txt"

# ---------------------------------------------------------------------------
# 5. Scheduled jobs
# ---------------------------------------------------------------------------
h "SCHEDULED JOBS"
{
    echo "=== /etc/crontab ==="
    cat /etc/crontab 2>/dev/null

    echo "=== /etc/cron.d/ ==="
    ls -la /etc/cron.d/ 2>/dev/null
    for f in /etc/cron.d/*; do [ -f "$f" ] && { echo "--- $f ---"; cat "$f"; }; done

    echo "=== /var/spool/cron/ (root) ==="
    [ "$(id -u)" -eq 0 ] && run ls -la /var/spool/cron/crontabs/ 2>/dev/null || run ls -la /var/spool/cron/ 2>/dev/null
    for f in /var/spool/cron/crontabs/* /var/spool/cron/*; do
        [ -f "$f" ] && { echo "--- $f ---"; cat "$f"; }
    done 2>/dev/null

    echo "=== at jobs ==="
    run atq

    echo "=== systemd timers ==="
    run systemctl list-timers --all --no-pager

    echo "=== /etc/cron.allow / /etc/at.allow ==="
    for f in /etc/cron.allow /etc/at.allow; do
        echo "--- $f ---"; cat "$f" 2>/dev/null || echo "(not present)"
    done

    echo "=== /etc/cron.deny / /etc/at.deny ==="
    for f in /etc/cron.deny /etc/at.deny; do
        echo "--- $f ---"; cat "$f" 2>/dev/null || echo "(not present)"
    done
} | tee "${TRIDIR}/05-cron.txt"

# ---------------------------------------------------------------------------
# 6. Services
# ---------------------------------------------------------------------------
h "SERVICES"
{
    echo "=== all systemd units (running) ==="
    run systemctl list-units --type=service --state=running --no-pager

    echo "=== all systemd units (failed) ==="
    run systemctl list-units --type=service --state=failed --no-pager

    echo "=== enabled units ==="
    run systemctl list-unit-files --state=enabled --no-pager

    echo "=== /etc/inetd.conf and xinetd ==="
    cat /etc/inetd.conf 2>/dev/null
    ls -la /etc/xinetd.d/ 2>/dev/null
} | tee "${TRIDIR}/06-services.txt"

# ---------------------------------------------------------------------------
# 7. SUID/SGID files
# ---------------------------------------------------------------------------
h "SUID/SGID FILES"
if [ "$QUICK" = "1" ]; then
    echo "[skip] --quick mode — skipping SUID/SGID scan" | tee "${TRIDIR}/07-suid.txt"
else
    {
        echo "=== SUID files ==="
        find / -xdev -perm -4000 -type f -ls 2>/dev/null | sort

        echo "=== SGID files ==="
        find / -xdev -perm -2000 -type f -ls 2>/dev/null | sort
    } | tee "${TRIDIR}/07-suid.txt"
    echo "  SUID count: $(grep -c 'SUID\|^/' "${TRIDIR}/07-suid.txt" 2>/dev/null || echo 0)"
fi

# ---------------------------------------------------------------------------
# 8. World-writable files & directories
# ---------------------------------------------------------------------------
h "WORLD-WRITABLE"
if [ "$QUICK" = "1" ]; then
    echo "[skip] --quick mode" | tee "${TRIDIR}/08-worldwrite.txt"
else
    {
        echo "=== world-writable files (NOT sticky) ==="
        find / -xdev -type f -perm -0002 -not -perm -1000 -ls 2>/dev/null | sort

        echo "=== world-writable directories (NOT sticky) ==="
        find / -xdev -type d -perm -0002 -not -perm -1000 -ls 2>/dev/null | sort
    } | tee "${TRIDIR}/08-worldwrite.txt"
fi

# ---------------------------------------------------------------------------
# 9. Startup scripts
# ---------------------------------------------------------------------------
h "STARTUP SCRIPTS"
{
    echo "=== /etc/rc.local ==="
    cat /etc/rc.local 2>/dev/null

    echo "=== /etc/profile.d/ ==="
    ls -la /etc/profile.d/ 2>/dev/null
    for f in /etc/profile.d/*.sh; do [ -f "$f" ] && { echo "--- $f ---"; cat "$f"; }; done

    echo "=== /etc/init.d/ (legacy) ==="
    ls -la /etc/init.d/ 2>/dev/null

    echo "=== systemd /etc/systemd/system/ (non-vendor) ==="
    ls -la /etc/systemd/system/*.service 2>/dev/null

    echo "=== ~/.bashrc / ~/.profile / ~/.bash_profile (all users) ==="
    getent passwd | awk -F: '$3>=1000 || $1=="root"{print $1":"$6}' | while IFS=: read u home; do
        for f in "$home/.bashrc" "$home/.profile" "$home/.bash_profile" "$home/.bash_logout"; do
            [ -f "$f" ] && { echo "--- $f (user: $u) ---"; cat "$f"; }
        done
    done
} | tee "${TRIDIR}/09-startup.txt"

# ---------------------------------------------------------------------------
# 10. Login history
# ---------------------------------------------------------------------------
h "LOGIN HISTORY"
{
    echo "=== last (successful logins) ==="
    last -50 2>/dev/null

    echo "=== lastb (failed logins, root required) ==="
    [ "$(id -u)" -eq 0 ] && run lastb -20 || echo "  [skip] not root"

    echo "=== w (currently logged in) ==="
    w 2>/dev/null

    echo "=== /var/log/auth.log tail (Debian) ==="
    tail -200 /var/log/auth.log 2>/dev/null

    echo "=== journalctl auth (Fedora) ==="
    run journalctl -u sshd --since "24 hours ago" --no-pager 2>/dev/null | tail -200

    echo "=== failed SSH attempts summary ==="
    grep -oP 'from \K[\d.]+' /var/log/auth.log 2>/dev/null | sort | uniq -c | sort -rn | head -20 || \
    journalctl -u sshd --since "24 hours ago" --no-pager 2>/dev/null | grep -oP 'from \K[\d.]+' | sort | uniq -c | sort -rn | head -20
} | tee "${TRIDIR}/10-logins.txt"

# ---------------------------------------------------------------------------
# 11. Package changes
# ---------------------------------------------------------------------------
h "PACKAGE CHANGES"
{
    if command -v dpkg >/dev/null 2>&1; then
        echo "=== recently installed packages (apt/dpkg) ==="
        grep ' install ' /var/log/dpkg.log 2>/dev/null | tail -100
        echo "=== recently removed packages ==="
        grep ' remove ' /var/log/dpkg.log 2>/dev/null | tail -50
    fi
    if command -v rpm >/dev/null 2>&1; then
        echo "=== recently installed packages (rpm) ==="
        rpm -qa --last 2>/dev/null | head -100
    fi
    if command -v dnf >/dev/null 2>&1; then
        echo "=== dnf history (last 30) ==="
        dnf history list 2>/dev/null | head -30
    fi
} | tee "${TRIDIR}/11-packages.txt"

# ---------------------------------------------------------------------------
# 12. AIDE integrity check
# ---------------------------------------------------------------------------
h "AIDE FILE INTEGRITY"
{
    if command -v aide >/dev/null 2>&1; then
        DB=/var/lib/aide/aide.db
        if [ -f "$DB" ]; then
            echo "=== aide --check output ==="
            aide --check 2>&1 | tail -100
        else
            echo "  [!] No AIDE baseline found at $DB"
            echo "  Run: sudo aide --init && sudo mv /var/lib/aide/aide.db.new /var/lib/aide/aide.db"
        fi
    else
        echo "  [skip] aide not installed"
    fi
} | tee "${TRIDIR}/12-aide.txt"

# ---------------------------------------------------------------------------
# 13. Key file checksums
# ---------------------------------------------------------------------------
h "KEY FILE CHECKSUMS"
KEY_FILES=(
    /etc/passwd /etc/shadow /etc/group /etc/gshadow
    /etc/ssh/sshd_config /etc/sudoers
    /etc/crontab /etc/hosts /etc/resolv.conf
    /etc/login.defs /etc/security/pwquality.conf
    /etc/pam.d/common-auth /etc/pam.d/system-auth
)
{
    for f in "${KEY_FILES[@]}"; do
        if [ -f "$f" ]; then
            sha256sum "$f" 2>/dev/null
        fi
    done
} | tee "${TRIDIR}/13-checksums.txt"
echo "  Checksum file: ${TRIDIR}/13-checksums.txt"

# ---------------------------------------------------------------------------
# Symlink to latest
# ---------------------------------------------------------------------------
ln -sfn "$TRIDIR" "$TRIAGE_LINK" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Compare mode
# ---------------------------------------------------------------------------
if [ "$COMPARE" = "1" ]; then
    PREV=$(ls -dt "${WORKDIR}/triage"/20* 2>/dev/null | grep -v "$TS" | head -1)
    if [ -n "$PREV" ] && [ -d "$PREV" ]; then
        printf '\n=== DIFF vs %s ===\n' "$PREV"
        for f in users network processes suid; do
            num=$(ls "${TRIDIR}/"[0-9]*-${f}.txt 2>/dev/null | head -1)
            prev_num=$(ls "${PREV}/"[0-9]*-${f}.txt 2>/dev/null | head -1)
            [ -z "$num" ] || [ -z "$prev_num" ] && continue
            echo "--- $f ---"
            diff "$prev_num" "$num" 2>/dev/null | head -60 || true
        done
    else
        echo "[compare] No previous triage run found to compare against"
    fi
fi

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
printf '\n=%.0s' {1..72}; echo
printf 'Triage complete: %s\n' "$TRIDIR"
printf 'Files written:\n'
ls -1 "$TRIDIR"/*.txt 2>/dev/null | while read f; do
    printf '  %s  (%d lines)\n' "$(basename "$f")" "$(wc -l < "$f")"
done
printf '\nNext: run watchdog-linux.sh in the background to monitor for changes\n'
