#!/usr/bin/env bash
# =============================================================================
# bootstrap-fedora.sh — Fedora 43 first-run setup for eCitadel
# =============================================================================
# Installs forensics/admin tools, creates ~/.rrintel workdir, initializes
# the AIDE baseline, and stages neighbor scripts.
#
# DOES NOT install nmap, wireshark, or masscan — these are competition-flagged
# and will score negatively if found on a defender box.
#
# USAGE:
#   sudo bash bootstrap-fedora.sh
#
# ENV FLAGS:
#   AIDE_INIT=0    skip aide --init (slow, ~2-3 min)
#   NO_UPDATE=1    skip dnf check-update
# =============================================================================

set -eu
LANG=C; export LANG

[ "$(id -u)" -ne 0 ] && { echo "must run as root: sudo bash $0" >&2; exit 1; }

REAL_USER="${SUDO_USER:-$USER}"
REAL_HOME="$(getent passwd "$REAL_USER" | cut -d: -f6)"
WORKDIR="${REAL_HOME}/.rrintel"

echo "[*] eCitadel bootstrap — Fedora 43"
echo "[*] user: $REAL_USER  home: $REAL_HOME"

# ---------------------------------------------------------------------------
# Packages
# ---------------------------------------------------------------------------
PKGS=(
    # Core admin
    git curl wget ca-certificates gnupg2
    neovim vim-enhanced nano
    tmux screen less
    rsync openssh-clients

    # Network / DNS (NO nmap, NO wireshark — competition-flagged)
    bind-utils net-tools iproute
    tcpdump traceroute mtr iperf3
    socat

    # Text + JSON
    jq ripgrep fd-find

    # Process / forensics
    htop lsof strace ltrace file binutils
    aide auditd

    # File utilities
    tree unzip zip xz p7zip

    # Python3
    python3 python3-pip

    # PAM / pwquality
    pam libpwquality

    # Useful for IR
    foremost
)

if [ "${NO_UPDATE:-0}" != "1" ]; then
    echo "[*] dnf check-update"
    dnf check-update -y || true
fi

echo "[*] installing ${#PKGS[@]} packages"
dnf install -y "${PKGS[@]}" || true

# ---------------------------------------------------------------------------
# Workdir
# ---------------------------------------------------------------------------
echo "[*] creating $WORKDIR"
install -d -m 700 -o "$REAL_USER" -g "$REAL_USER" "$WORKDIR"
install -d -m 700 -o "$REAL_USER" -g "$REAL_USER" "${WORKDIR}/bin"
install -d -m 700 -o "$REAL_USER" -g "$REAL_USER" "${WORKDIR}/evidence"
install -d -m 700 -o "$REAL_USER" -g "$REAL_USER" "${WORKDIR}/triage"
install -d -m 700 -o "$REAL_USER" -g "$REAL_USER" "${WORKDIR}/notes"

# ---------------------------------------------------------------------------
# Stage neighbor scripts
# ---------------------------------------------------------------------------
BOOTSTRAP_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRIPTS_ROOT="$(cd "${BOOTSTRAP_DIR}/.." && pwd 2>/dev/null || true)"

stage() {
    local src="$1" dst="$2"
    if [ -f "$src" ]; then
        install -m 750 -o "$REAL_USER" -g "$REAL_USER" "$src" "$dst"
        echo "    staged: $(basename "$src")"
    fi
}

if [ -d "${SCRIPTS_ROOT}" ]; then
    echo "[*] staging scripts into ${WORKDIR}/bin"
    stage "${SCRIPTS_ROOT}/harden/harden-fedora.sh"   "${WORKDIR}/bin/harden-fedora.sh"
    stage "${SCRIPTS_ROOT}/triage/triage-linux.sh"    "${WORKDIR}/bin/triage-linux.sh"
    stage "${SCRIPTS_ROOT}/watchdog/watchdog-linux.sh" "${WORKDIR}/bin/watchdog-linux.sh"
fi

# ---------------------------------------------------------------------------
# Configure auditd to start on boot
# ---------------------------------------------------------------------------
echo "[*] enabling auditd"
systemctl enable auditd 2>/dev/null && systemctl start auditd 2>/dev/null || true


# ---------------------------------------------------------------------------
# SELinux — verify enforcing
# ---------------------------------------------------------------------------
if command -v getenforce >/dev/null 2>&1; then
    MODE=$(getenforce)
    echo "[*] SELinux mode: $MODE"
    if [ "$MODE" != "Enforcing" ]; then
        echo "[!] setting SELinux to enforcing"
        setenforce 1 || true
        sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
    fi
fi

# ---------------------------------------------------------------------------
# AIDE baseline initialization
# ---------------------------------------------------------------------------
if [ "${AIDE_INIT:-1}" = "1" ]; then
    echo "[*] initializing AIDE baseline (this takes 2-3 minutes)"
    if command -v aide >/dev/null 2>&1; then
        aide --init 2>&1 | tail -10
        mv /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db 2>/dev/null || true
        echo "    AIDE baseline saved to /var/lib/aide/aide.db"
    fi
else
    echo "[*] AIDE_INIT=0 — skipping aide init"
fi

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------
echo
echo "[done] bootstrap complete"
echo
echo "Workdir: ${WORKDIR}/"
echo
echo "Next steps (run as $REAL_USER):"
echo "  sudo bash ${WORKDIR}/bin/harden-fedora.sh --dry-run   # preview hardening"
echo "  sudo bash ${WORKDIR}/bin/harden-fedora.sh             # apply hardening"
echo "  sudo systemctl reload ssh                              # pick up SSH changes"
echo "  bash ${WORKDIR}/bin/triage-linux.sh                   # capture baseline"
echo "  nohup bash ${WORKDIR}/bin/watchdog-linux.sh &         # start monitoring"
