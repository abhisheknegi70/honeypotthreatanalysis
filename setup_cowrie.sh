#!/usr/bin/env bash
# =============================================================================
# setup_cowrie.sh — Install & configure Cowrie SSH/Telnet honeypot on Ubuntu
# =============================================================================
#
# PURPOSE
#   Automates a full Cowrie deployment on a fresh Ubuntu 22.04/24.04 VM:
#     • Installs OS-level dependencies
#     • Creates a dedicated "cowrie" system user (no login shell)
#     • Clones Cowrie from source, builds a Python virtualenv
#     • Configures fake hostname, filesystem, and SSH/Telnet listeners
#     • Redirects external ports 22/23 → Cowrie's high ports via iptables
#     • Registers a systemd service so Cowrie survives reboots
#
# USAGE
#   chmod +x setup_cowrie.sh
#   sudo ./setup_cowrie.sh
#
# ASSUMPTIONS (double-check these)
#   • You're on Ubuntu 22.04 or 24.04 — package names may differ on other distros.
#   • Cowrie's master branch is used; pin a tag if you want reproducibility.
#   • The fake hostname "svr-prod-web04" is arbitrary — change it to whatever
#     looks realistic for your scenario.
#   • iptables NAT is used for port redirection. If your VM uses nftables
#     exclusively, you'll need to translate these rules.
# =============================================================================

set -euo pipefail   # Exit on error, undefined vars, or pipe failures
IFS=$'\n\t'         # Safer word splitting

# ── Colour helpers (for readable output) ─────────────────────────────────────
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m' # No colour

info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*"; exit 1; }

# ── Pre-flight checks ────────────────────────────────────────────────────────
# We need root because we install packages, create users, and write systemd units.
if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root (use sudo)."
fi

# ── Configuration variables ──────────────────────────────────────────────────
# Change these to taste.  The COWRIE_* vars control what attackers see.
COWRIE_USER="cowrie"                          # Dedicated OS user
COWRIE_HOME="/home/${COWRIE_USER}"            # Home directory
COWRIE_REPO="https://github.com/cowrie/cowrie.git"
COWRIE_DIR="${COWRIE_HOME}/cowrie"             # Where the repo lives
COWRIE_SSH_PORT=2222                          # Internal high port for SSH
COWRIE_TELNET_PORT=2223                       # Internal high port for Telnet
COWRIE_FAKE_HOSTNAME="svr-prod-web04"         # What attackers see in the prompt
EXTERNAL_SSH_PORT=22                          # Real port exposed to the internet
EXTERNAL_TELNET_PORT=23                       # Real port exposed to the internet

# =============================================================================
# STEP 1 — Install OS-level dependencies
# =============================================================================
# Cowrie is Python-based but needs a C compiler for some pip packages (e.g.,
# twisted, bcrypt).  We also grab git, virtualenv, and iptables.

info "Step 1/7 — Installing OS dependencies…"

apt-get update -qq

apt-get install -y -qq \
    git \
    python3 \
    python3-dev \
    python3-venv \
    python3-pip \
    libssl-dev \
    libffi-dev \
    build-essential \
    libpython3-dev \
    iptables \
    jq            # handy for inspecting cowrie.json later

info "Dependencies installed."

# =============================================================================
# STEP 2 — Create a dedicated "cowrie" system user
# =============================================================================
# Security best practice: never run a honeypot as root.  We create a system
# user with no login shell so it can't be used interactively.

info "Step 2/7 — Creating '${COWRIE_USER}' system user…"

if id "${COWRIE_USER}" &>/dev/null; then
    warn "User '${COWRIE_USER}' already exists — skipping creation."
else
    adduser --disabled-password --gecos "" --home "${COWRIE_HOME}" "${COWRIE_USER}"
    info "User '${COWRIE_USER}' created."
fi

# =============================================================================
# STEP 3 — Clone Cowrie & set up the Python virtualenv
# =============================================================================
# We clone into /home/cowrie/cowrie and build a venv so Cowrie's dependencies
# don't pollute the system Python.

info "Step 3/7 — Cloning Cowrie and building virtualenv…"

if [[ -d "${COWRIE_DIR}" ]]; then
    warn "Cowrie directory already exists — pulling latest."
    cd "${COWRIE_DIR}" && sudo -u "${COWRIE_USER}" git pull --ff-only
else
    sudo -u "${COWRIE_USER}" git clone "${COWRIE_REPO}" "${COWRIE_DIR}"
fi

cd "${COWRIE_DIR}"

# Create virtualenv inside the Cowrie directory
sudo -u "${COWRIE_USER}" python3 -m venv "${COWRIE_DIR}/cowrie-env"

# Activate and install requirements
# (We run pip as the cowrie user to keep file ownership clean.)
sudo -u "${COWRIE_USER}" "${COWRIE_DIR}/cowrie-env/bin/pip" install --upgrade pip setuptools
sudo -u "${COWRIE_USER}" "${COWRIE_DIR}/cowrie-env/bin/pip" install -r "${COWRIE_DIR}/requirements.txt"

info "Virtualenv ready."

# =============================================================================
# STEP 4 — Configure Cowrie
# =============================================================================
# Cowrie reads etc/cowrie.cfg (user overrides) on top of etc/cowrie.cfg.dist
# (defaults).  We only set what we need to change — everything else inherits
# from the dist file.

info "Step 4/7 — Writing Cowrie configuration…"

COWRIE_CFG="${COWRIE_DIR}/etc/cowrie.cfg"

cat > "${COWRIE_CFG}" <<EOF
# =============================================================================
# cowrie.cfg — User overrides (auto-generated by setup_cowrie.sh)
# =============================================================================
# See etc/cowrie.cfg.dist for full documentation of every option.

# ── General ──────────────────────────────────────────────────────────────────
[honeypot]
# The hostname attackers see when they get a shell prompt.
# Pick something that looks like a real server to encourage exploration.
hostname = ${COWRIE_FAKE_HOSTNAME}

# Where Cowrie stores session logs, TTY recordings, and downloaded files.
log_path = var/log/cowrie
download_path = var/lib/cowrie/downloads
tty_path = var/lib/cowrie/tty

# Enable the fake filesystem so attackers can 'ls', 'cat /etc/passwd', etc.
# The default filesystem pickle ships with Cowrie (honeyfs/).
contents_path = honeyfs

# Timezone shown in the fake shell (UTC keeps analysis simpler).
timezone = UTC

# ── SSH listener ─────────────────────────────────────────────────────────────
[ssh]
enabled = true
listen_endpoints = tcp:${COWRIE_SSH_PORT}:interface=0.0.0.0

# Fake SSH version string — pick something plausible.
# (Real OpenSSH on Ubuntu 22.04 would show 8.9; we mimic an older version
# to look like a slightly neglected server.)
version = SSH-2.0-OpenSSH_7.9p1 Debian-10+deb10u2

# ── Telnet listener ──────────────────────────────────────────────────────────
[telnet]
enabled = true
listen_endpoints = tcp:${COWRIE_TELNET_PORT}:interface=0.0.0.0

# ── JSON logging ─────────────────────────────────────────────────────────────
# This is the log format we'll ship to Splunk.
[output_jsonlog]
enabled = true
logfile = var/log/cowrie/cowrie.json
epoch = false
EOF

chown "${COWRIE_USER}:${COWRIE_USER}" "${COWRIE_CFG}"

info "Configuration written to ${COWRIE_CFG}."

# =============================================================================
# STEP 5 — Set up port redirection (iptables NAT)
# =============================================================================
# Cowrie runs as an unprivileged user, so it can't bind to ports < 1024.
# We use iptables PREROUTING rules to redirect:
#   external :22  →  Cowrie :2222
#   external :23  →  Cowrie :2223
#
# IMPORTANT: If your VM's real SSH daemon is on port 22, you MUST move it
# to another port first (e.g., 22222) or you'll lock yourself out.
#
# To move sshd:
#   1. Edit /etc/ssh/sshd_config → Port 22222
#   2. sudo systemctl restart sshd
#   3. Reconnect on port 22222 before running this script.

info "Step 5/7 — Configuring iptables port redirection…"

warn "Make sure your real SSH daemon is NOT on port ${EXTERNAL_SSH_PORT}!"
warn "If it is, move it first (see comments in this script)."

# Flush any existing Cowrie NAT rules (idempotent re-runs)
iptables  -t nat -D PREROUTING -p tcp --dport "${EXTERNAL_SSH_PORT}"    -j REDIRECT --to-port "${COWRIE_SSH_PORT}"    2>/dev/null || true
iptables  -t nat -D PREROUTING -p tcp --dport "${EXTERNAL_TELNET_PORT}" -j REDIRECT --to-port "${COWRIE_TELNET_PORT}" 2>/dev/null || true

# Add the rules
iptables  -t nat -A PREROUTING -p tcp --dport "${EXTERNAL_SSH_PORT}"    -j REDIRECT --to-port "${COWRIE_SSH_PORT}"
iptables  -t nat -A PREROUTING -p tcp --dport "${EXTERNAL_TELNET_PORT}" -j REDIRECT --to-port "${COWRIE_TELNET_PORT}"

info "Port ${EXTERNAL_SSH_PORT} → ${COWRIE_SSH_PORT}, port ${EXTERNAL_TELNET_PORT} → ${COWRIE_TELNET_PORT}."

# Persist iptables rules across reboots
if command -v netfilter-persistent &>/dev/null; then
    netfilter-persistent save
else
    warn "netfilter-persistent not found. Install iptables-persistent to"
    warn "survive reboots:  apt-get install -y iptables-persistent"
fi

# =============================================================================
# STEP 6 — Create a systemd service
# =============================================================================
# This lets Cowrie start on boot and be managed with systemctl.

info "Step 6/7 — Installing systemd service…"

cat > /etc/systemd/system/cowrie.service <<EOF
[Unit]
Description=Cowrie SSH/Telnet Honeypot
Documentation=https://cowrie.readthedocs.io
After=network.target
Wants=network.target

[Service]
Type=simple
User=${COWRIE_USER}
Group=${COWRIE_USER}
WorkingDirectory=${COWRIE_DIR}

# Cowrie's bin/cowrie uses twistd under the hood.
# We call twistd directly so systemd can track the PID.
ExecStart=${COWRIE_DIR}/cowrie-env/bin/python3 ${COWRIE_DIR}/cowrie-env/bin/twistd \
    --nodaemon \
    --pidfile= \
    -l - \
    cowrie

Restart=on-failure
RestartSec=10

# Harden the service (defense in depth — the honeypot itself is the risk).
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${COWRIE_DIR}/var

[Install]
WantedBy=multi-user.target
EOF

# Ensure Cowrie's var directories exist with correct ownership
sudo -u "${COWRIE_USER}" mkdir -p "${COWRIE_DIR}/var/log/cowrie"
sudo -u "${COWRIE_USER}" mkdir -p "${COWRIE_DIR}/var/lib/cowrie/downloads"
sudo -u "${COWRIE_USER}" mkdir -p "${COWRIE_DIR}/var/lib/cowrie/tty"

systemctl daemon-reload
systemctl enable cowrie.service

info "Systemd service installed and enabled."

# =============================================================================
# STEP 7 — Start Cowrie and verify
# =============================================================================

info "Step 7/7 — Starting Cowrie…"

systemctl start cowrie.service

# Give it a moment to spin up
sleep 3

if systemctl is-active --quiet cowrie.service; then
    info "Cowrie is running!"
    info "  SSH  listening on :${COWRIE_SSH_PORT} (external :${EXTERNAL_SSH_PORT})"
    info "  Telnet listening on :${COWRIE_TELNET_PORT} (external :${EXTERNAL_TELNET_PORT})"
    info "  JSON log: ${COWRIE_DIR}/var/log/cowrie/cowrie.json"
    echo ""
    info "Test it:  ssh -p ${EXTERNAL_SSH_PORT} root@localhost"
    info "  (any password will be 'accepted' — that's the point!)"
else
    error "Cowrie failed to start. Check:  journalctl -u cowrie.service -n 50"
fi

echo ""
info "═══════════════════════════════════════════════════════════════"
info " Setup complete.  Next steps:"
info "   1. Move your real SSH daemon off port 22 if you haven't already."
info "   2. Install & configure the Splunk Universal Forwarder"
info "      (see splunk_forwarder/ in this repo)."
info "   3. Verify events in Splunk (see splunk_verification_searches.md)."
info "═══════════════════════════════════════════════════════════════"
