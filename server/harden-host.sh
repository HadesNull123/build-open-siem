#!/usr/bin/env bash
# Baseline hardening of the machine that runs the bootstrap server in Docker (called by install-bootstrap.sh,
# on by default). Docker-aware: IP forwarding and Docker's own firewall rules are left alone.
#   - sysctl network and kernel settings (CIS Ubuntu 1.5 / 3.3)
#   - SSH: no root password login, no empty passwords, 4 tries, no X11, idle timeout
#   - UFW: deny incoming except SSH and the bootstrap port
#   - automatic security updates, auditd with rules for Docker (CIS Docker 1.1.x)
#   - Docker daemon: no-new-privileges, live-restore, no userland proxy, rotated container logs
# Every changed file is backed up to /var/backups/siem-bootstrap-hardening/; undo with harden-host.sh --undo.
# Usage: harden-host.sh BOOTSTRAP_PORT [--undo]
set -Eeuo pipefail
PORT="${1:?bootstrap port}"; MODE="${2:-apply}"
BK=/var/backups/siem-bootstrap-hardening
say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mWarning:\033[0m %s\n' "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }
backup() { local f; for f in "$@"; do [[ -e "$f" && ! -e "$BK$f" ]] && { mkdir -p "$BK$(dirname "$f")"; cp -a "$f" "$BK$f"; }; done; return 0; }

if [[ "$MODE" == --undo ]]; then
  [[ -d "$BK" ]] || { echo "Nothing to undo"; exit 0; }
  rm -f /etc/sysctl.d/60-siem-bootstrap.conf /etc/ssh/sshd_config.d/60-siem-bootstrap.conf /etc/audit/rules.d/60-siem-docker.rules
  (cd "$BK" && find . -type f -print0 | while IFS= read -r -d '' f; do cp -a "$f" "/${f#./}"; done)
  have ufw && ufw --force disable >/dev/null || true
  echo "Restored the files from $BK; restart docker and ssh to apply."
  exit 0
fi

say "Hardening this machine (Docker-aware baseline)"
mkdir -p "$BK"; chmod 700 "$BK"
export DEBIAN_FRONTEND=noninteractive
if have apt-get; then
  apt-get install -y -qq ufw auditd unattended-upgrades >/dev/null 2>&1 || warn "Could not install ufw/auditd/unattended-upgrades"
fi

# --- kernel and network
cat >/etc/sysctl.d/60-siem-bootstrap.conf <<'SYSCTL'
# siem-installer: bootstrap host baseline (ip_forward stays as Docker needs it)
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.tcp_syncookies = 1
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
fs.suid_dumpable = 0
SYSCTL
sysctl -q --system >/dev/null 2>&1 || warn "Some sysctl settings could not be applied here (containers do not allow all of them)"

# --- SSH (only if this machine runs an SSH server)
if have sshd && [[ -d /etc/ssh ]]; then
  mkdir -p /etc/ssh/sshd_config.d
  cat >/etc/ssh/sshd_config.d/60-siem-bootstrap.conf <<'SSH'
# siem-installer: bootstrap host baseline
PermitRootLogin prohibit-password
PermitEmptyPasswords no
MaxAuthTries 4
X11Forwarding no
ClientAliveInterval 300
ClientAliveCountMax 3
LoginGraceTime 60
SSH
  if sshd -t 2>/dev/null; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
  else
    rm -f /etc/ssh/sshd_config.d/60-siem-bootstrap.conf; warn "sshd refused the settings, SSH left unchanged"
  fi
fi

# --- firewall: SSH (its real port) and the bootstrap port. Docker publishes ports through its own chains.
if have ufw; then
  ssh_ports="$( (have sshd && sshd -T 2>/dev/null | awk '$1=="port"{print $2}') || true)"
  ssh_ports="${ssh_ports:-22}"
  ufw --force default deny incoming >/dev/null
  ufw --force default allow outgoing >/dev/null
  for p in $ssh_ports; do ufw allow "$p/tcp" comment ssh >/dev/null; done
  ufw allow "$PORT/tcp" comment siem-bootstrap >/dev/null
  ufw --force enable >/dev/null 2>&1 || warn "UFW could not be enabled here"
fi

# --- automatic security updates
if [[ -d /etc/apt/apt.conf.d ]]; then
  backup /etc/apt/apt.conf.d/20auto-upgrades
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >/etc/apt/apt.conf.d/20auto-upgrades
fi

# --- audit rules for Docker
if [[ -d /etc/audit ]]; then
  mkdir -p /etc/audit/rules.d
  cat >/etc/audit/rules.d/60-siem-docker.rules <<'AUDIT'
-w /usr/bin/dockerd -k docker
-w /usr/bin/containerd -k docker
-w /var/lib/docker -k docker
-w /etc/docker -k docker
-w /lib/systemd/system/docker.service -k docker
-w /lib/systemd/system/docker.socket -k docker
-w /etc/default/docker -k docker
-w /etc/docker/daemon.json -k docker
AUDIT
  (augenrules --load >/dev/null 2>&1 || systemctl restart auditd >/dev/null 2>&1) || warn "auditd rules saved, load them after a reboot"
fi

# --- Docker daemon: merged into an existing daemon.json, Docker is restarted only if something changed
mkdir -p /etc/docker; backup /etc/docker/daemon.json
have python3 || warn "python3 missing: Docker daemon settings left unchanged"
if have python3 && python3 - /etc/docker/daemon.json <<'PY'
import json, os, sys
p = sys.argv[1]
cur = json.load(open(p)) if os.path.exists(p) and os.path.getsize(p) else {}
want = {"no-new-privileges": True, "live-restore": True, "userland-proxy": False,
        "log-driver": "json-file", "log-opts": {"max-size": "10m", "max-file": "3"}}
new = dict(cur); new.update({k: v for k, v in want.items() if k not in cur})
if new == cur:
    sys.exit(1)
json.dump(new, open(p, "w"), indent=2)
PY
then
  chmod 644 /etc/docker/daemon.json
  if systemctl is-active --quiet docker 2>/dev/null; then systemctl restart docker || warn "Restart Docker to apply daemon.json"; fi
fi
say "Hardening done (undo: $(dirname "$0")/harden-host.sh $PORT --undo)"
