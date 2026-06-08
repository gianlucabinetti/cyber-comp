#!/usr/bin/env sh
# =============================================================================
# harden-pfsense.sh — pfSense hardening for eCitadel competition
# =============================================================================
# pfSense runs on FreeBSD — all sysctl params are BSD-style, not Linux.
# This script touches ONLY settings safe to change in a scored environment.
#
# SECTIONS:
#   1. SSH hardening         — sshd_config (OpenSSH on FreeBSD)
#   2. FreeBSD sysctl        — network + kernel hardening
#   3. cron restriction      — /etc/cron.allow
#   4. legal banner          — /etc/issue (console) + SSH banner
#   5. file permissions      — /etc/master.passwd, /etc/shadow
#
# WILL NOT:
#   - Touch pf firewall rules    (scored services unknown)
#   - Disable the web GUI        (scored)
#   - Disable SSH if enabled     (may be scored)
#   - Reset passwords            (breaks scoring engine creds)
#
# USAGE:
#   sudo sh harden-pfsense.sh --dry-run
#   sudo sh harden-pfsense.sh
#
# NOTE: pfSense stores its config in /cf/conf/config.xml. Some web-GUI
# settings written there will override what this script sets on next boot.
# For persistent SSH changes, also apply them in System > Advanced > Admin.
# =============================================================================

DRYRUN=0
case "${1:-}" in --dry-run|-n) DRYRUN=1 ;; esac

WORKDIR="${HOME}/.rrintel"
mkdir -p "$WORKDIR" 2>/dev/null || true
chmod 700 "$WORKDIR" 2>/dev/null || true

TS=$(date -u +%Y%m%d-%H%M%SZ)
LOG="${WORKDIR}/harden-pfsense-$(hostname)-${TS}.log"
BACKUPS="${WORKDIR}/backups/${TS}"

APPLIED=0; SKIPPED=0; FAILED=0

section()   { printf '\n=== %s ===\n' "$1" | tee -a "$LOG"; }
mark_ok()   { APPLIED=$((APPLIED+1));  printf '  [ ok ]  %s\n' "$*" | tee -a "$LOG"; }
mark_skip() { SKIPPED=$((SKIPPED+1));  printf '  [skip]  %s\n' "$*" | tee -a "$LOG"; }
mark_dry()  {                           printf '  [DRY ]  %s\n' "$*" | tee -a "$LOG"; }
mark_fail() { FAILED=$((FAILED+1));    printf '  [FAIL]  %s\n' "$*" | tee -a "$LOG"; }
info()      { printf '  [info]  %s\n' "$*" | tee -a "$LOG"; }

backup_file() {
    [ -f "$1" ] || return 0
    [ "$DRYRUN" = "1" ] && return 0
    local dst="${BACKUPS}${1}"
    mkdir -p "$(dirname "$dst")"
    cp -p -- "$1" "$dst"
}

{
    echo "eCitadel — pfSense hardening"
    echo "host:    $(hostname)"
    echo "utc:     $(date -u)"
    echo "version: $(cat /etc/version 2>/dev/null || echo unknown)"
    echo "dryrun:  $DRYRUN"
    echo "log:     $LOG"
} | tee "$LOG"

if [ "$(id -u)" -ne 0 ]; then
    mark_fail "must run as root: sudo sh $0"
    exit 1
fi

# set_sshd <keyword> <value>
set_sshd() {
    local key=$1 val=$2
    local file=/etc/ssh/sshd_config
    local label="sshd_config: ${key}"
    [ -f "$file" ] || { mark_fail "$label : $file missing"; return; }
    local cur
    cur=$(grep -iE "^[[:space:]]*${key}[[:space:]]+" "$file" 2>/dev/null | tail -1 | awk '{print $2}')
    lo_cur=$(printf '%s' "${cur:-}" | tr 'A-Z' 'a-z')
    lo_val=$(printf '%s' "$val" | tr 'A-Z' 'a-z')
    if [ "$lo_cur" = "$lo_val" ]; then
        mark_skip "$label already = $val"; return
    fi
    [ "$DRYRUN" = "1" ] && { mark_dry "$label : ${cur:-<missing>} -> $val"; return; }
    backup_file "$file"
    if [ -n "${cur:-}" ]; then
        sed -i '' -E "s|^[[:space:]]*#?[[:space:]]*${key}[[:space:]]+.*$|${key} ${val}|I" "$file" \
            || { mark_fail "$label : sed failed"; return; }
    else
        printf '\n%s %s\n' "$key" "$val" >> "$file"
    fi
    post=$(grep -iE "^[[:space:]]*${key}[[:space:]]+" "$file" | tail -1 | awk '{print $2}')
    lo_post=$(printf '%s' "${post:-}" | tr 'A-Z' 'a-z')
    [ "$lo_post" = "$lo_val" ] \
        && mark_ok "$label : ${cur:-<missing>} -> $val" \
        || mark_fail "$label : verify reads '${post:-<missing>}'"
}

# set_sysctl_bsd <key> <value>
set_sysctl_bsd() {
    local key=$1 val=$2
    local cur
    cur=$(sysctl -n "$key" 2>/dev/null || echo "")
    if [ "$cur" = "$val" ]; then
        mark_skip "sysctl $key already = $val"; return
    fi
    [ "$DRYRUN" = "1" ] && { mark_dry "sysctl $key : ${cur:-<missing>} -> $val"; return; }
    if sysctl -w "${key}=${val}" >/dev/null 2>&1; then
        mark_ok "sysctl $key : ${cur:-<missing>} -> $val"
    else
        mark_fail "sysctl $key : failed to set"
    fi
}

# =============================================================================
# SECTION 1 — SSH hardening
# =============================================================================
section "sshd_config"

# Core settings
set_sshd PermitRootLogin         no
set_sshd PermitEmptyPasswords    no
set_sshd MaxAuthTries            4
set_sshd MaxSessions             4
set_sshd LoginGraceTime          30
set_sshd ClientAliveInterval     300
set_sshd ClientAliveCountMax     2
set_sshd X11Forwarding           no
set_sshd AllowAgentForwarding    no
set_sshd AllowTcpForwarding      no
set_sshd UsePAM                  yes
set_sshd IgnoreRhosts            yes
set_sshd HostbasedAuthentication no
set_sshd LogLevel                VERBOSE
set_sshd Protocol                2

# Cipher / MAC restriction
set_sshd Ciphers     "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr,chacha20-poly1305@openssh.com"
set_sshd MACs        "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"
set_sshd KexAlgorithms "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256"

if [ "$DRYRUN" = "0" ]; then
    if /usr/sbin/sshd -t 2>/tmp/sshd-t.$$; then
        mark_ok "sshd -t config validates"
        info "apply with: /etc/rc.d/sshd restart"
    else
        mark_fail "sshd -t FAILED — do NOT restart"
        sed 's/^/        /' /tmp/sshd-t.$$ | tee -a "$LOG"
    fi
    rm -f /tmp/sshd-t.$$
fi

# =============================================================================
# SECTION 2 — FreeBSD sysctl hardening
# NOTE: these use FreeBSD sysctl names, not Linux names
# =============================================================================
section "sysctl (FreeBSD)"

# Network — anti-spoofing / anti-redirect
set_sysctl_bsd net.inet.ip.redirect          0
set_sysctl_bsd net.inet6.ip6.redirect        0
set_sysctl_bsd net.inet.ip.sourceroute       0
set_sysctl_bsd net.inet.ip.accept_sourceroute 0
set_sysctl_bsd net.inet.icmp.bmcastecho      0
set_sysctl_bsd net.inet.icmp.icmplim         100
set_sysctl_bsd net.inet.tcp.blackhole        2
set_sysctl_bsd net.inet.udp.blackhole        1

# SYN flood protection
set_sysctl_bsd net.inet.tcp.syncookies       1
set_sysctl_bsd net.inet.tcp.syncache.rexmtlimit 0

# Log suspicious packets
set_sysctl_bsd net.inet.ip.fw.verbose        1

# Security — process visibility
set_sysctl_bsd security.bsd.see_other_uids  0
set_sysctl_bsd security.bsd.see_other_gids  0
set_sysctl_bsd security.bsd.unprivileged_read_msgbuf 0

# Disable core dumps for setuid binaries
set_sysctl_bsd kern.sugid_coredump          0

# Persist settings across reboots
if [ "$DRYRUN" = "0" ]; then
    SYSCTLCONF=/etc/sysctl.conf
    backup_file "$SYSCTLCONF"
    touch "$SYSCTLCONF"
    for kv in \
        "net.inet.ip.redirect=0" \
        "net.inet6.ip6.redirect=0" \
        "net.inet.ip.sourceroute=0" \
        "net.inet.ip.accept_sourceroute=0" \
        "net.inet.icmp.bmcastecho=0" \
        "net.inet.tcp.syncookies=1" \
        "net.inet.tcp.blackhole=2" \
        "net.inet.udp.blackhole=1" \
        "security.bsd.see_other_uids=0" \
        "security.bsd.see_other_gids=0" \
        "kern.sugid_coredump=0"
    do
        k="${kv%%=*}"
        v="${kv##*=}"
        if grep -q "^${k}=" "$SYSCTLCONF" 2>/dev/null; then
            sed -i '' "s|^${k}=.*|${k}=${v}|" "$SYSCTLCONF"
        else
            printf '%s=%s\n' "$k" "$v" >> "$SYSCTLCONF"
        fi
    done
    mark_ok "/etc/sysctl.conf updated for persistence"
fi

# =============================================================================
# SECTION 3 — cron restriction
# =============================================================================
section "cron restriction"
for f in /var/cron/allow /etc/cron.allow; do
    [ -d "$(dirname "$f")" ] || continue
    cur=""
    [ -f "$f" ] && cur=$(tr '\n' ' ' < "$f" | sed 's/[[:space:]]*$//')
    if [ "$cur" = "root" ]; then
        mark_skip "$f already root-only"; continue
    fi
    [ "$DRYRUN" = "1" ] && { mark_dry "$f -> root-only"; continue; }
    backup_file "$f"
    echo "root" > "$f" && chmod 600 "$f" && mark_ok "$f -> root-only (600)" || mark_fail "$f write failed"
done

# =============================================================================
# SECTION 4 — legal banner
# =============================================================================
section "legal banner"
BANNER="*******************************************************************************
AUTHORIZED ACCESS ONLY — eCitadel Competition System
Unauthorized access is prohibited and monitored. Disconnect now if unauthorized.
*******************************************************************************"

if [ "$DRYRUN" = "1" ]; then
    mark_dry "would write /etc/issue and set Banner in sshd_config"
else
    backup_file /etc/issue
    printf '%s\n' "$BANNER" > /etc/issue
    chmod 644 /etc/issue
    mark_ok "/etc/issue written"
    set_sshd Banner /etc/issue
fi

# =============================================================================
# SECTION 5 — file permissions
# =============================================================================
section "critical file permissions"
for spec in \
    "/etc/master.passwd 600 root:wheel" \
    "/etc/passwd        644 root:wheel" \
    "/etc/group         644 root:wheel"
do
    # shellcheck disable=SC2086
    set -- $spec
    f=$1 wmode=$2 wown=$3
    [ -e "$f" ] || { info "$f not found — skipping"; continue; }
    cur_mode=$(stat -f '%Lp' "$f" 2>/dev/null || stat -c '%a' "$f" 2>/dev/null)
    cur_own=$(stat -f '%Su:%Sg' "$f" 2>/dev/null || stat -c '%U:%G' "$f" 2>/dev/null)
    if [ "$cur_mode" = "$wmode" ] && [ "$cur_own" = "$wown" ]; then
        mark_skip "$f ($cur_mode $cur_own)"; continue
    fi
    [ "$DRYRUN" = "1" ] && { mark_dry "$f : $cur_mode $cur_own -> $wmode $wown"; continue; }
    backup_file "$f"
    chown "$wown" "$f" && chmod "$wmode" "$f" && mark_ok "$f -> $wmode $wown" || mark_fail "$f chmod/chown failed"
done

# =============================================================================
# SUMMARY
# =============================================================================
section "SUMMARY"
TOTAL=$((APPLIED + SKIPPED + FAILED))
printf '\n  applied : %d\n  skipped : %d\n  failed  : %d\n  total   : %d\n\n' \
    "$APPLIED" "$SKIPPED" "$FAILED" "$TOTAL" | tee -a "$LOG"

if [ "$FAILED" -gt 0 ]; then
    printf '  [!]  %d failure(s) — review %s\n' "$FAILED" "$LOG" | tee -a "$LOG"
    exit 2
elif [ "$DRYRUN" = "1" ]; then
    printf '  [.]  dry-run — rerun without --dry-run to apply\n' | tee -a "$LOG"
else
    printf '  [+]  pfSense hardening applied\n' | tee -a "$LOG"
    printf '  IMPORTANT: Some sshd settings need GUI confirmation:\n'
    printf '    System > Advanced > Admin Access > SSH\n'
fi

printf '\nLog:     %s\n' "$LOG"
printf 'Backups: %s/\n' "$BACKUPS"
