#!/usr/bin/env bash
# =============================================================================
# harden-fedora.sh — Fedora 43 hardening for eCitadel competition
# =============================================================================
# SECTIONS (all idempotent, all verified, all logged):
#   1.  login.defs          — password aging policy
#   2.  pwquality.conf      — password complexity (PAM)
#   3.  pam_faillock        — account lockout after bad attempts
#   4.  sshd_config         — SSH hardening + cipher/MAC restriction
#   5.  sysctl              — kernel + network hardening
#   6.  cron.allow/at.allow — restrict scheduling to root
#   7.  shadow perms        — /etc/shadow + /etc/gshadow permissions
#   8.  auditd              — kernel audit rules (persistence detection)
#   9.  shell umask         — tighten default file creation mask
#  10.  legal banner        — /etc/issue.net + SSH banner
#
# WILL NOT:
#   - Touch ufw/nftables    (scored ports unknown at runtime)
#   - Set PasswordAuthentication no  (scoring engine uses passwords)
#   - Reset/lock any passwords       (breaks scoring engine creds)
#   - Disable services               (scored services unknown)
#   - Remove SUID bits               (breaks sudo/su/passwd)
#
# USAGE:
#   sudo bash harden-fedora.sh --dry-run    # preview only
#   sudo bash harden-fedora.sh              # apply
#   sudo MIN_LEN=16 MAX_AGE=45 bash harden-fedora.sh
#
# TUNABLES (env vars):
#   MIN_LEN      password min length          (default: 14)
#   MAX_AGE      PASS_MAX_DAYS               (default: 60)
#   MIN_AGE      PASS_MIN_DAYS               (default: 1)
#   WARN_AGE     PASS_WARN_AGE               (default: 7)
#   LOCKOUT_N    failed attempts before lock  (default: 5)
#   LOCKOUT_T    lockout duration in seconds  (default: 600)
#   DO_*         set to 0 to skip a section   (default: 1)
#
# BACKUPS: every modified file is backed up to ~/.rrintel/backups/<ts>/
# LOG:     ~/.rrintel/harden-fedora-<host>-<ts>.log
# =============================================================================

set -uo pipefail
LANG=C; export LANG

# ---------------------------------------------------------------------------
# Args
# ---------------------------------------------------------------------------
DRY_RUN=0
case "${1:-}" in
    --dry-run|-n) DRY_RUN=1 ;;
    -h|--help) sed -n '2,60p' "$0"; exit 0 ;;
esac

# ---------------------------------------------------------------------------
# Tunables
# ---------------------------------------------------------------------------
MIN_LEN="${MIN_LEN:-14}"
MAX_AGE="${MAX_AGE:-60}"
MIN_AGE="${MIN_AGE:-1}"
WARN_AGE="${WARN_AGE:-7}"
LOCKOUT_N="${LOCKOUT_N:-5}"
LOCKOUT_T="${LOCKOUT_T:-600}"

DO_LOGIN_DEFS="${DO_LOGIN_DEFS:-1}"
DO_PWQUALITY="${DO_PWQUALITY:-1}"
DO_FAILLOCK="${DO_FAILLOCK:-1}"
DO_SSHD="${DO_SSHD:-1}"
DO_SYSCTL="${DO_SYSCTL:-1}"
DO_CRON="${DO_CRON:-1}"
DO_PERMS="${DO_PERMS:-1}"
DO_AUDITD="${DO_AUDITD:-1}"
DO_UMASK="${DO_UMASK:-1}"
DO_BANNER="${DO_BANNER:-1}"

# ---------------------------------------------------------------------------
# Workdir + log
# ---------------------------------------------------------------------------
WORKDIR="${HOME}/.rrintel"
mkdir -p "$WORKDIR" 2>/dev/null || true
chmod 700 "$WORKDIR" 2>/dev/null || true

TS=$(date -u +%Y%m%d-%H%M%SZ)
LOG="${WORKDIR}/harden-fedora-$(hostname)-${TS}.log"
BACKUPS="${WORKDIR}/backups/${TS}"

APPLIED=0; SKIPPED=0; FAILED=0

# ---------------------------------------------------------------------------
# Colour + output helpers
# ---------------------------------------------------------------------------
if [ -t 1 ]; then
    G="$(printf '\033[32m')"; R="$(printf '\033[31m')"
    Y="$(printf '\033[33m')"; C="$(printf '\033[36m')"; N="$(printf '\033[0m')"
else
    G=""; R=""; Y=""; C=""; N=""
fi

section()   { printf '\n%s=== %s ===%s\n' "$Y" "$1" "$N" | tee -a "$LOG"; }
mark_ok()   { APPLIED=$((APPLIED+1));  printf '  %s[ ok ]%s  %s\n' "$G" "$N" "$*" | tee -a "$LOG"; }
mark_skip() { SKIPPED=$((SKIPPED+1));  printf '  [skip]  %s\n' "$*" | tee -a "$LOG"; }
mark_dry()  {                           printf '  %s[DRY ]%s  %s\n' "$C" "$N" "$*" | tee -a "$LOG"; }
mark_fail() { FAILED=$((FAILED+1));    printf '  %s[FAIL]%s  %s\n' "$R" "$N" "$*" | tee -a "$LOG"; }
info()      { printf '  [info]  %s\n' "$*" | tee -a "$LOG"; }

# ---------------------------------------------------------------------------
# Header
# ---------------------------------------------------------------------------
{
    echo "eCitadel — Fedora 43 hardening"
    echo "host:    $(hostname)"
    echo "utc:     $(date -u)"
    echo "distro:  $(. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown}")"
    echo "user:    $(id -un) (euid $(id -u))"
    echo "dryrun:  $DRY_RUN"
    echo "policy:  minlen=$MIN_LEN max_age=${MAX_AGE}d min_age=${MIN_AGE}d warn=${WARN_AGE}d lockout=${LOCKOUT_N}/${LOCKOUT_T}s"
    echo "log:     $LOG"
} | tee "$LOG"

if [ "$(id -u)" -ne 0 ]; then
    mark_fail "must run as root: sudo bash $0"
    exit 1
fi

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
backup_file() {
    local f=$1
    [ -f "$f" ] || return 0
    [ "$DRY_RUN" = "1" ] && return 0
    local dst="${BACKUPS}${f}"
    mkdir -p "$(dirname "$dst")"
    cp -p -- "$f" "$dst"
}

# set_kv_space <file> <key> <value>   — space-separated (login.defs style)
set_kv_space() {
    local file=$1 key=$2 val=$3
    local label="${file##*/}: ${key}"
    local cur=""
    [ -f "$file" ] && cur=$(awk -v k="$key" '$1==k{print $2;exit}' "$file")
    if [ "$cur" = "$val" ]; then
        mark_skip "$label already = $val"; return
    fi
    if [ "$DRY_RUN" = "1" ]; then
        mark_dry "$label : ${cur:-<missing>} -> $val"; return
    fi
    backup_file "$file"
    if [ -n "$cur" ]; then
        sed -i -E "s|^([[:space:]]*${key}[[:space:]]+).*|\1${val}|" "$file" || { mark_fail "$label : sed failed"; return; }
    else
        printf '\n%s\t%s\n' "$key" "$val" >> "$file"
    fi
    local post
    post=$(awk -v k="$key" '$1==k{print $2;exit}' "$file")
    [ "$post" = "$val" ] && mark_ok "$label : ${cur:-<missing>} -> $val" || mark_fail "$label : verify reads '$post'"
}

# set_kv_equals <file> <key> <value>  — equals-separated (pwquality.conf style)
set_kv_equals() {
    local file=$1 key=$2 val=$3
    local label="${file##*/}: ${key}"
    local cur=""
    [ -f "$file" ] && cur=$(awk -F'=' -v k="$key" '$1~("^[[:space:]]*"k"[[:space:]]*$"){gsub(/[ \t]/,"",$2);print $2;exit}' "$file")
    if [ "$cur" = "$val" ]; then
        mark_skip "$label already = $val"; return
    fi
    if [ "$DRY_RUN" = "1" ]; then
        mark_dry "$label : ${cur:-<missing>} -> $val"; return
    fi
    backup_file "$file"
    if [ ! -f "$file" ]; then
        printf '%s = %s\n' "$key" "$val" > "$file"
    elif [ -n "$cur" ]; then
        sed -i -E "s|^([[:space:]]*${key}[[:space:]]*=[[:space:]]*).*|\1${val}|" "$file" || { mark_fail "$label : sed failed"; return; }
    else
        printf '\n%s = %s\n' "$key" "$val" >> "$file"
    fi
    local post
    post=$(awk -F'=' -v k="$key" '$1~("^[[:space:]]*"k"[[:space:]]*$"){gsub(/[ \t]/,"",$2);print $2;exit}' "$file")
    [ "$post" = "$val" ] && mark_ok "$label : ${cur:-<missing>} -> $val" || mark_fail "$label : verify reads '$post'"
}

# set_sshd <keyword> <value>
set_sshd() {
    local key=$1 val=$2
    local file=/etc/ssh/sshd_config
    local label="sshd_config: ${key}"
    [ -f "$file" ] || { mark_fail "$label : $file missing"; return; }
    local cur
    cur=$(grep -iE "^[[:space:]]*${key}[[:space:]]+" "$file" 2>/dev/null | tail -1 | awk '{print $2}')
    if [ "$(printf '%s' "${cur:-}" | tr 'A-Z' 'a-z')" = "$(printf '%s' "$val" | tr 'A-Z' 'a-z')" ]; then
        mark_skip "$label already = $val"; return
    fi
    if [ "$DRY_RUN" = "1" ]; then
        mark_dry "$label : ${cur:-<missing>} -> $val"; return
    fi
    backup_file "$file"
    if [ -n "${cur:-}" ]; then
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*${key}[[:space:]]+.*$|${key} ${val}|I" "$file" || { mark_fail "$label : sed failed"; return; }
    else
        printf '\n%s %s\n' "$key" "$val" >> "$file"
    fi
    local post
    post=$(grep -iE "^[[:space:]]*${key}[[:space:]]+" "$file" | tail -1 | awk '{print $2}')
    [ "$(printf '%s' "${post:-}" | tr 'A-Z' 'a-z')" = "$(printf '%s' "$val" | tr 'A-Z' 'a-z')" ] \
        && mark_ok "$label : ${cur:-<missing>} -> $val" \
        || mark_fail "$label : verify reads '${post:-<missing>}'"
}

# =============================================================================
# SECTION 1 — /etc/login.defs
# =============================================================================
[ "$DO_LOGIN_DEFS" = "1" ] && {
    section "login.defs"
    set_kv_space /etc/login.defs PASS_MIN_DAYS  "$MIN_AGE"
    set_kv_space /etc/login.defs PASS_MAX_DAYS  "$MAX_AGE"
    set_kv_space /etc/login.defs PASS_MIN_LEN   "$MIN_LEN"
    set_kv_space /etc/login.defs PASS_WARN_AGE  "$WARN_AGE"
    set_kv_space /etc/login.defs UMASK          "027"
    set_kv_space /etc/login.defs LOGIN_RETRIES  "3"
    set_kv_space /etc/login.defs LOGIN_TIMEOUT  "60"
}

# =============================================================================
# SECTION 2 — /etc/security/pwquality.conf
# =============================================================================
[ "$DO_PWQUALITY" = "1" ] && {
    section "pwquality.conf"
    if [ ! -d /etc/security ]; then
        info "/etc/security missing — is libpam-pwquality installed?"
    else
        set_kv_equals /etc/security/pwquality.conf minlen           "$MIN_LEN"
        set_kv_equals /etc/security/pwquality.conf dcredit          "-1"
        set_kv_equals /etc/security/pwquality.conf ucredit          "-1"
        set_kv_equals /etc/security/pwquality.conf lcredit          "-1"
        set_kv_equals /etc/security/pwquality.conf ocredit          "-1"
        set_kv_equals /etc/security/pwquality.conf minclass         "3"
        set_kv_equals /etc/security/pwquality.conf maxrepeat        "3"
        set_kv_equals /etc/security/pwquality.conf maxsequence      "4"
        set_kv_equals /etc/security/pwquality.conf enforce_for_root "1"
        set_kv_equals /etc/security/pwquality.conf dictcheck        "1"
        set_kv_equals /etc/security/pwquality.conf retry            "3"
    fi
}

# =============================================================================
# SECTION 3 — pam_faillock (account lockout)
# =============================================================================
[ "$DO_FAILLOCK" = "1" ] && {
    section "pam_faillock (account lockout)"
    FLCONF=/etc/security/faillock.conf
    if [ -f "$FLCONF" ]; then
        set_kv_equals "$FLCONF" deny           "$LOCKOUT_N"
        set_kv_equals "$FLCONF" fail_interval  "900"
        set_kv_equals "$FLCONF" unlock_time    "$LOCKOUT_T"
        set_kv_equals "$FLCONF" even_deny_root "1"
        set_kv_equals "$FLCONF" audit          "1"
        set_kv_equals "$FLCONF" silent         "0"
    else
        info "$FLCONF not found — is libpam-modules installed? (dnf install libpam-modules)"
    fi

    # Ensure pam_faillock is wired into PAM on Fedora 43
    PAM_AUTH=/etc/pam.d/system-auth
    if [ -f "$PAM_AUTH" ]; then
        if grep -q 'pam_faillock' "$PAM_AUTH" 2>/dev/null; then
            mark_skip "$PAM_AUTH: pam_faillock already present"
        elif [ "$DRY_RUN" = "1" ]; then
            mark_dry "$PAM_AUTH: would prepend pam_faillock preauth + postauth lines"
        else
            backup_file "$PAM_AUTH"
            # Insert before the first auth line
            sed -i '1s/^/auth    required        pam_faillock.so preauth\n/' "$PAM_AUTH"
            # Append postauth after last auth line
            printf 'auth    required        pam_faillock.so authfail\n' >> "$PAM_AUTH"
            mark_ok "$PAM_AUTH: pam_faillock wired in"
        fi
    else
        info "$PAM_AUTH not found"
    fi
    PAM_ACCT=/etc/pam.d/system-auth-ac
    if [ -f "$PAM_ACCT" ]; then
        if grep -q 'pam_faillock' "$PAM_ACCT" 2>/dev/null; then
            mark_skip "$PAM_ACCT: pam_faillock already present"
        elif [ "$DRY_RUN" = "1" ]; then
            mark_dry "$PAM_ACCT: would add pam_faillock account line"
        else
            backup_file "$PAM_ACCT"
            printf 'account required        pam_faillock.so\n' >> "$PAM_ACCT"
            mark_ok "$PAM_ACCT: pam_faillock account line added"
        fi
    fi
}

# =============================================================================
# SECTION 4 — /etc/ssh/sshd_config
# =============================================================================
[ "$DO_SSHD" = "1" ] && {
    section "sshd_config"

    # Core safety settings
    set_sshd PermitRootLogin            no
    set_sshd PermitEmptyPasswords       no
    set_sshd MaxAuthTries               4
    set_sshd MaxSessions                4
    set_sshd LoginGraceTime             30
    set_sshd ClientAliveInterval        300
    set_sshd ClientAliveCountMax        2
    set_sshd X11Forwarding              no
    set_sshd AllowAgentForwarding       no
    set_sshd AllowTcpForwarding         no
    set_sshd UsePAM                     yes
    set_sshd IgnoreRhosts               yes
    set_sshd HostbasedAuthentication    no
    set_sshd LogLevel                   VERBOSE
    set_sshd PrintLastLog               yes

    # Cipher / MAC / Kex restriction (remove weak algorithms)
    # WARNING: if the scoring engine uses an old OpenSSH client and fails to
    # connect, comment out Ciphers and MACs lines and reload sshd.
    set_sshd Ciphers      "aes256-gcm@openssh.com,aes128-gcm@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr,chacha20-poly1305@openssh.com"
    set_sshd MACs         "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256"
    set_sshd KexAlgorithms "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group14-sha256"

    # Validate config before reporting done
    if [ "$DRY_RUN" = "0" ] && command -v sshd >/dev/null 2>&1; then
        if sshd -t 2>/tmp/sshd-t.$$; then
            mark_ok "sshd -t config validates"
            info "apply with: systemctl reload sshd"
        else
            mark_fail "sshd -t FAILED — do NOT reload"
            sed 's/^/        /' /tmp/sshd-t.$$ | tee -a "$LOG"
        fi
        rm -f /tmp/sshd-t.$$
    fi
}

# =============================================================================
# SECTION 5 — sysctl
# =============================================================================
[ "$DO_SYSCTL" = "1" ] && {
    section "sysctl"
    SCTL=/etc/sysctl.d/99-eciv-harden.conf

    DESIRED=$(cat <<'SYSCTL_EOF'
# eCitadel hardening — written by harden-fedora.sh

# IPv4 anti-spoofing
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1

# ARP hardening
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2

# IPv4 forwarding off (NOT for routers — comment out if this box routes)
net.ipv4.ip_forward = 0

# IPv6 hardening
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.default.forwarding = 0
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0

# Kernel info disclosure
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
kernel.yama.ptrace_scope = 1

# Core dumps off
fs.suid_dumpable = 0
kernel.core_uses_pid = 1

# Full ASLR
kernel.randomize_va_space = 2

# Disable magic SysRq
kernel.sysrq = 0

# Perf hardening
kernel.perf_event_paranoid = 3
SYSCTL_EOF
)

    if [ -f "$SCTL" ] && [ "$(cat "$SCTL")" = "$DESIRED" ]; then
        mark_skip "$SCTL already at target"
    elif [ "$DRY_RUN" = "1" ]; then
        mark_dry "would write $SCTL and run sysctl --system"
    else
        backup_file "$SCTL"
        printf '%s\n' "$DESIRED" > "$SCTL"
        chmod 644 "$SCTL"
        if sysctl --system >/dev/null 2>"${WORKDIR}/sysctl-apply.err"; then
            mark_ok "$SCTL written and applied"
        else
            mark_fail "wrote $SCTL but sysctl --system errored (see ${WORKDIR}/sysctl-apply.err)"
        fi
    fi
}

# =============================================================================
# SECTION 6 — cron.allow / at.allow
# =============================================================================
[ "$DO_CRON" = "1" ] && {
    section "cron.allow / at.allow"
    for f in /etc/cron.allow /etc/at.allow; do
        cur=""
        [ -f "$f" ] && cur=$(tr '\n' ' ' < "$f" | sed 's/[[:space:]]*$//')
        if [ "$cur" = "root" ]; then
            mark_skip "$f already root-only"
            continue
        fi
        if [ "$DRY_RUN" = "1" ]; then
            mark_dry "$f : '${cur:-<missing>}' -> 'root'"
            continue
        fi
        backup_file "$f"
        echo "root" > "$f" && chmod 600 "$f"
        post=$(tr '\n' ' ' < "$f" | sed 's/[[:space:]]*$//')
        [ "$post" = "root" ] && mark_ok "$f -> root-only (600)" || mark_fail "$f : verify failed"
    done
}

# =============================================================================
# SECTION 7 — shadow file permissions
# =============================================================================
[ "$DO_PERMS" = "1" ] && {
    section "shadow file permissions"
    for spec in \
        "/etc/passwd  644 root:root" \
        "/etc/group   644 root:root" \
        "/etc/shadow  640 root:shadow" \
        "/etc/gshadow 640 root:shadow"
    do
        # shellcheck disable=SC2086
        set -- $spec
        f=$1 want_mode=$2 want_own=$3
        [ -e "$f" ] || { info "$f missing — skipping"; continue; }
        cur_mode=$(stat -c '%a' "$f")
        cur_own=$(stat -c '%U:%G' "$f")
        # Shadow files: accept 000 root:root (Fedora style) or 640 root:shadow
        if { [ "$f" = "/etc/shadow" ] || [ "$f" = "/etc/gshadow" ]; } && \
           { [ "$cur_mode" = "000" ] || { [ "$cur_mode" = "640" ] && [ "$cur_own" = "root:shadow" ]; }; }; then
            mark_skip "$f safe ($cur_mode $cur_own)"
            continue
        fi
        if [ "$cur_mode" = "$want_mode" ] && [ "$cur_own" = "$want_own" ]; then
            mark_skip "$f safe ($cur_mode $cur_own)"
            continue
        fi
        if [ "$DRY_RUN" = "1" ]; then
            mark_dry "$f : $cur_mode $cur_own -> $want_mode $want_own"
            continue
        fi
        backup_file "$f"
        chown "$want_own" "$f"; chmod "$want_mode" "$f"
        post_mode=$(stat -c '%a' "$f"); post_own=$(stat -c '%U:%G' "$f")
        [ "$post_mode" = "$want_mode" ] && [ "$post_own" = "$want_own" ] \
            && mark_ok "$f -> $want_mode $want_own" \
            || mark_fail "$f verify shows $post_mode $post_own"
    done
}

# =============================================================================
# SECTION 8 — auditd rules
# =============================================================================
[ "$DO_AUDITD" = "1" ] && {
    section "auditd rules"
    if ! command -v auditctl >/dev/null 2>&1; then
        info "auditctl not found — install auditd: dnf install auditd"
    else
        ARULES=/etc/audit/rules.d/99-eciv.rules
        DESIRED_AUDIT=$(cat <<'AUDIT_EOF'
# eCitadel — audit rules written by harden-fedora.sh

# Identity files
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity

# SSH configuration
-w /etc/ssh/sshd_config -p wa -k sshd
-w /etc/ssh/sshd_config.d/ -p wa -k sshd

# Privilege escalation
-w /etc/sudoers -p wa -k sudoers
-w /etc/sudoers.d/ -p wa -k sudoers
-w /usr/bin/sudo -p x -k sudo_exec

# Scheduling
-w /etc/crontab -p wa -k cron
-w /etc/cron.d/ -p wa -k cron
-w /var/spool/cron/ -p wa -k cron
-w /etc/at.allow -p wa -k cron
-w /etc/cron.allow -p wa -k cron

# Startup scripts
-w /etc/rc.local -p wa -k startup
-w /etc/init.d/ -p wa -k startup
-w /etc/systemd/system/ -p wa -k startup

# Module loading (rootkit detection)
-w /sbin/insmod -p x -k modules
-w /sbin/rmmod -p x -k modules
-w /sbin/modprobe -p x -k modules
-a always,exit -F arch=b64 -S init_module -S delete_module -k modules

# Login/logout tracking
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins

# Privileged commands
-a always,exit -F arch=b64 -F euid=0 -F auid!=4294967295 -S execve -k root_commands
AUDIT_EOF
)
        if [ -f "$ARULES" ] && [ "$(cat "$ARULES")" = "$DESIRED_AUDIT" ]; then
            mark_skip "$ARULES already at target"
        elif [ "$DRY_RUN" = "1" ]; then
            mark_dry "would write $ARULES and load rules"
        else
            backup_file "$ARULES"
            printf '%s\n' "$DESIRED_AUDIT" > "$ARULES"
            if augenrules --load 2>/dev/null || auditctl -R "$ARULES" 2>/dev/null; then
                mark_ok "auditd rules written and loaded"
                systemctl enable auditd 2>/dev/null && mark_ok "auditd enabled at boot" || true
            else
                mark_fail "auditd rules written but failed to load"
            fi
        fi
    fi
}

# =============================================================================
# SECTION 9 — shell umask
# =============================================================================
[ "$DO_UMASK" = "1" ] && {
    section "shell umask"
    for f in /etc/profile /etc/bashrc; do
        [ -f "$f" ] || continue
        if grep -q 'eciv-umask' "$f" 2>/dev/null; then
            mark_skip "$f umask 027 already set"
        elif [ "$DRY_RUN" = "1" ]; then
            mark_dry "$f : would append umask 027"
        else
            backup_file "$f"
            printf '\n# eciv-umask\numask 027\n' >> "$f"
            mark_ok "$f : umask 027 appended"
        fi
    done
}

# =============================================================================
# SECTION 10 — legal banner
# =============================================================================
[ "$DO_BANNER" = "1" ] && {
    section "legal banner"
    BANNER_TEXT="*******************************************************************************
AUTHORIZED ACCESS ONLY — eCitadel Competition System
Unauthorized access or use is strictly prohibited and monitored.
All sessions are logged. Disconnect now if you are not authorized.
*******************************************************************************"

    if [ "$DRY_RUN" = "1" ]; then
        mark_dry "would write /etc/issue.net and set Banner in sshd_config"
    else
        backup_file /etc/issue.net
        printf '%s\n' "$BANNER_TEXT" > /etc/issue.net
        chmod 644 /etc/issue.net
        mark_ok "/etc/issue.net written"
        set_sshd Banner /etc/issue.net
    fi
}


# =============================================================================
# SECTION 11 — SELinux enforcement (Fedora only)
# =============================================================================
section "SELinux"
if command -v getenforce >/dev/null 2>&1; then
    MODE=$(getenforce)
    info "current SELinux mode: $MODE"
    if [ "$MODE" = "Enforcing" ]; then
        mark_skip "SELinux already Enforcing"
    elif [ "$DRY_RUN" = "1" ]; then
        mark_dry "SELinux $MODE -> Enforcing"
    else
        setenforce 1 2>/dev/null && mark_ok "SELinux set to Enforcing (runtime)" || mark_fail "setenforce 1 failed"
        SELCFG=/etc/selinux/config
        if [ -f "$SELCFG" ]; then
            backup_file "$SELCFG"
            sed -i 's/^SELINUX=.*/SELINUX=enforcing/' "$SELCFG"
            post=$(awk -F= '/^SELINUX=/{print $2}' "$SELCFG")
            [ "$post" = "enforcing" ] \
                && mark_ok "$SELCFG: SELINUX=enforcing" \
                || mark_fail "$SELCFG: verify reads '$post'"
        fi
    fi
else
    info "getenforce not found — is selinux-policy installed?"
fi

# =============================================================================
# SUMMARY
# =============================================================================
section "SUMMARY"
TOTAL=$((APPLIED + SKIPPED + FAILED))
{
    printf '\n  applied : %d\n' "$APPLIED"
    printf   '  skipped : %d  (already at target)\n' "$SKIPPED"
    printf   '  failed  : %d\n' "$FAILED"
    printf   '  total   : %d\n\n' "$TOTAL"
} | tee -a "$LOG"

if [ "$FAILED" -gt 0 ]; then
    printf '  [!]  %d failure(s) — review %s\n' "$FAILED" "$LOG" | tee -a "$LOG"
    EXIT=2
elif [ "$DRY_RUN" = "1" ]; then
    printf '  [.]  dry-run — rerun without --dry-run to apply\n' | tee -a "$LOG"
    EXIT=0
else
    printf '  [+]  hardening applied\n' | tee -a "$LOG"
    EXIT=0
fi

[ "$DO_SSHD" = "1" ] && [ "$DRY_RUN" = "0" ] && [ "$FAILED" -eq 0 ] && \
    printf '\n  Reload SSH:  systemctl reload ssh\n'

printf '\nLog:     %s\n' "$LOG"
printf 'Backups: %s\n' "${BACKUPS}/"
exit $EXIT
