#!/usr/bin/env bash
# OS hardening following the CIS Ubuntu Linux Benchmark (Level 1 by default, Level 2 optional), run BEFORE the
# components are installed. Each step records the CIS item it refers to (grouped as in the Ubuntu 22.04/24.04
# benchmarks; exact numbers can differ between benchmark versions). Every changed file is backed up; undo with /usr/local/sbin/siem-hardening-undo.
#
# Lock-out protection: the SSH port in use is always kept open, "sshd -t" is checked before reloading, and password
# login is only disabled when an SSH key exists and the operator chose --ssh-key-only.
#
# Docker mode (node with Docker-based roles or --deploy-mode docker): CIS items that break Docker are skipped
# (ip_forward, blocking FORWARD, blacklisting overlay/br_netfilter) and CIS Docker Benchmark items are applied instead.
# shellcheck disable=SC2034
STEPS=(lynis_before backup kernel_modules sysctl ssh auditd updates fail2ban apparmor services accounts firewall docker_daemon)
# Re-run by install.sh --refresh when machines or modules are added to the cluster later
REFRESH_STEPS=(firewall)

HB="$SIEM_STATE/hardening"
MANIFEST="$HB/manifest.tsv"      # type<TAB>path (backup|created)
CONTROLS="$HB/controls.tsv"      # CIS item<TAB>status<TAB>note

level() { local l; l="$(json_get "$SIEM_ETC/node.json" "d.get('hardening',{}).get('level',1)")"; echo "${l:-1}"; }
# This machine runs containers: Docker mode, a role that uses Docker Compose (node.json uses_docker, from the
# bootstrap server), or Docker already installed. The Docker rules are written before Docker is installed.
docker_mode() {
  [[ "$(json_get "$SIEM_ETC/node.json" "d.get('deploy_mode','native') == 'docker' or bool(d.get('uses_docker'))")" == True ]] \
    || command -v dockerd >/dev/null 2>&1
}
test_mode() { [[ "$(plan_opt test_mode)" == True ]]; }
ssh_key_only() { [[ "$(json_get "$SIEM_ETC/node.json" "d.get('hardening',{}).get('ssh_key_only',False)")" == True ]]; }

control() { # control "CIS x.y" applied|skipped|warn "note"
  mkdir -p "$HB"
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$CONTROLS"
  case "$2" in
    applied) echo "[CIS $1] applied: $3" ;;
    skipped) echo "[CIS $1] SKIPPED: $3"; report warn "CIS $1 skipped: $3" ;;
    *) echo "[CIS $1] $2: $3" ;;
  esac
}
# Back up a file before changing it (once per file)
keep() {
  local f
  for f in "$@"; do
    grep -qP "^backup\t\Q$f\E$" "$MANIFEST" 2>/dev/null && continue
    if [[ -e "$f" ]]; then
      mkdir -p "$HB/backup$(dirname "$f")"
      cp -a "$f" "$HB/backup$f"
      printf 'backup\t%s\n' "$f" >>"$MANIFEST"
    else
      printf 'created\t%s\n' "$f" >>"$MANIFEST"
    fi
  done
}
can_kernel() { has_systemd && ! test_mode; }   # test containers cannot change the kernel or iptables

lynis_score() { lynis audit system --quick --no-colors 2>/dev/null | awk -F'[: ]+' '/Hardening index/{print $4; exit}'; }

s_lynis_before() {
  apt_install lynis
  local s; s="$(lynis_score || true)"
  mkdir -p "$HB"; echo "${s:-?}" >"$HB/lynis-before"
  note "Lynis score before hardening: ${s:-not measured}"
  kv_put "hardening/$(hostname -s)/lynis_before" "${s:-?}"
}

s_backup() {
  mkdir -p "$HB"; chmod 700 "$HB"
  : >"$CONTROLS"
  cat >/usr/local/sbin/siem-hardening-undo <<EOF
#!/usr/bin/env bash
# Undo the siem-installer hardening: restore backed-up files, delete created files, disable ufw.
set -u
HB="$HB"
[[ \$(id -u) == 0 ]] || { echo "Root required"; exit 1; }
read -r -p "Undo all hardening on this machine? (yes/no) " a; [[ "\$a" == yes ]] || exit 1
command -v ufw >/dev/null && ufw --force disable
tac "\$HB/manifest.tsv" | while IFS=\$'\t' read -r kind path; do
  case "\$kind" in
    backup) cp -a "\$HB/backup\$path" "\$path" && echo "restored \$path" ;;
    created) rm -rf "\$path" && echo "deleted \$path" ;;
  esac
done
sysctl --system >/dev/null 2>&1
command -v augenrules >/dev/null && augenrules --load >/dev/null 2>&1
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
systemctl restart auditd fail2ban 2>/dev/null
echo "Done. Removed packages (if any) are listed in \$HB/removed-packages.txt"
EOF
  chmod 700 /usr/local/sbin/siem-hardening-undo
  control "0" applied "backup in $HB, undo with siem-hardening-undo"
}

s_kernel_modules() {
  local f=/etc/modprobe.d/60-siem-cis.conf m mods=(cramfs freevxfs hfs hfsplus jffs2 udf)
  (( $(level) >= 2 )) && mods+=(usb-storage)
  keep "$f"
  : >"$f"
  for m in "${mods[@]}"; do printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" >>"$f"; done
  control "1.1.1" applied "blacklisted rarely used filesystem modules: ${mods[*]}"
  if docker_mode; then
    control "1.1.1 (overlay, br_netfilter)" skipped "Docker mode: Docker needs overlay and br_netfilter"
  fi
}

s_sysctl() {
  local f=/etc/sysctl.d/60-siem-cis.conf
  keep "$f"
  cat >"$f" <<'EOF'
# siem-installer: CIS 3.3 (network parameters) and 1.5 (process hardening)
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv4.icmp_ignore_bogus_error_responses = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.tcp_syncookies = 1
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = 1
kernel.dmesg_restrict = 1
fs.suid_dumpable = 0
fs.protected_hardlinks = 1
fs.protected_symlinks = 1
EOF
  if docker_mode; then
    control "3.3.1 (ip_forward=0)" skipped "Docker mode: containers need packet forwarding (net.ipv4.ip_forward=1)"
  else
    printf 'net.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\n' >>"$f"
    control "3.3.1" applied "IPv4/IPv6 packet forwarding disabled"
  fi
  if can_kernel; then
    sysctl -p "$f" >/dev/null
    control "3.3, 1.5" applied "network kernel parameters, ASLR, ptrace, core dumps"
  else
    sysctl -p "$f" >/dev/null 2>&1 || true
    control "3.3, 1.5" warn "wrote $f; a test container cannot apply it to the kernel"
  fi
}

ssh_port() { sshd -T 2>/dev/null | awk '/^port /{print $2; exit}'; }
has_admin_key() {
  local f
  for f in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do
    [[ -s "$f" ]] && grep -qE '^(ssh-|ecdsa-|sk-)' "$f" && return 0
  done
  return 1
}

s_ssh() {
  apt_install openssh-server
  local f=/etc/ssh/sshd_config.d/00-siem-cis.conf root_login=prohibit-password pw_auth="" fwd=no
  keep "$f" /etc/issue.net
  echo "This system is monitored. Authorised access only." >/etc/issue.net
  if ssh_key_only; then
    if has_admin_key; then
      pw_auth="PasswordAuthentication no"
      control "5.1 (PasswordAuthentication no)" applied "SSH login with keys only"
    else
      control "5.1 (PasswordAuthentication no)" skipped "no authorized_keys found: password login kept to avoid lock-out"
    fi
  else
    control "5.1 (PasswordAuthentication no)" skipped "the operator did not choose --ssh-key-only"
  fi
  if (( $(level) >= 2 )) && has_admin_key && compgen -G "/home/*/.ssh/authorized_keys" >/dev/null; then
    root_login=no
  fi
  # The Greenbone node serves its UI on 127.0.0.1: an SSH tunnel is needed
  if json_get "$SIEM_ETC/node.json" "'greenbone' in d['roles']" | grep -q True; then
    fwd=local
    control "5.1 (AllowTcpForwarding no)" skipped "the Greenbone node needs an SSH tunnel to 127.0.0.1:9392, only local forwarding allowed"
  fi
  cat >"$f" <<EOF
# siem-installer: CIS 5.1 (SSH Server). This file is loaded before the main sshd_config.
LogLevel VERBOSE
PermitRootLogin $root_login
${pw_auth}
PermitEmptyPasswords no
HostbasedAuthentication no
IgnoreRhosts yes
X11Forwarding no
AllowTcpForwarding $fwd
MaxAuthTries 4
MaxSessions 10
MaxStartups 10:30:60
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
Banner /etc/issue.net
DisableForwarding no
Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes192-ctr,aes128-ctr
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512,hmac-sha2-256
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256
EOF
  sed -i '/^DisableForwarding no$/d' "$f"
  chmod 600 "$f"
  install -d -m 0755 -o root -g root /run/sshd
  if ! sshd -t; then
    cp -a "$HB/backup$f" "$f" 2>/dev/null || rm -f "$f"
    die "The new SSH configuration is invalid and was removed to avoid locking the machine"
  fi
  chmod 600 /etc/ssh/sshd_config
  if has_systemd; then systemctl reload ssh 2>/dev/null || systemctl reload sshd; fi
  control "5.1" applied "SSH: PermitRootLogin $root_login, MaxAuthTries 4, strong ciphers, banner, session timeout"
}

s_auditd() {
  apt_install auditd audispd-plugins
  local f=/etc/audit/rules.d/50-siem-cis.rules
  keep "$f" /etc/audit/auditd.conf
  cat >"$f" <<'EOF'
## siem-installer: CIS 6.2/6.3 (auditd)
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -k time-change
-a always,exit -F arch=b32 -S adjtimex,settimeofday,clock_settime -k time-change
-w /etc/localtime -p wa -k time-change
-w /etc/group -p wa -k identity
-w /etc/passwd -p wa -k identity
-w /etc/gshadow -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/security/opasswd -p wa -k identity
-w /etc/sudoers -p wa -k scope
-w /etc/sudoers.d -p wa -k scope
-w /var/log/sudo.log -p wa -k actions
-w /etc/issue -p wa -k system-locale
-w /etc/issue.net -p wa -k system-locale
-w /etc/hosts -p wa -k system-locale
-w /etc/netplan -p wa -k system-locale
-w /etc/apparmor -p wa -k MAC-policy
-w /etc/apparmor.d -p wa -k MAC-policy
-w /var/log/lastlog -p wa -k logins
-w /var/run/faillock -p wa -k logins
-w /var/run/utmp -p wa -k session
-w /var/log/wtmp -p wa -k session
-w /var/log/btmp -p wa -k session
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S chown,fchown,lchown,fchownat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S setxattr,lsetxattr,fsetxattr,removexattr,lremovexattr,fremovexattr -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S creat,open,openat,truncate,ftruncate -F exit=-EPERM -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=unset -k mounts
-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=unset -k delete
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -k kernel_modules
-w /etc/siem-installer -p wa -k siem-installer
EOF
  if docker_mode; then
    cat >>"$f" <<'EOF'
## CIS Docker Benchmark 1.1.x: audit the Docker daemon and its configuration
-w /usr/bin/dockerd -p rwxa -k docker
-w /var/lib/docker -p wa -k docker
-w /etc/docker -p wa -k docker
-w /lib/systemd/system/docker.service -p wa -k docker
-w /lib/systemd/system/docker.socket -p wa -k docker
-w /etc/default/docker -p wa -k docker
-w /etc/containerd/config.toml -p wa -k docker
-w /usr/bin/containerd -p wa -k docker
-w /usr/bin/runc -p wa -k docker
EOF
    control "Docker 1.1.3-1.1.18" applied "auditd watches the Docker daemon, /var/lib/docker, /etc/docker"
  fi
  if (( $(level) >= 2 )); then
    echo "-e 2" >>"$f"
    control "6.3.3.x (-e 2)" applied "Level 2: audit rules locked until the next reboot"
  fi
  sed -i 's/^max_log_file_action.*/max_log_file_action = keep_logs/' /etc/audit/auditd.conf
  if can_kernel; then
    augenrules --load
    svc_start auditd
    control "6.2, 6.3" applied "auditd enabled, rules watch account, permission, time and kernel module changes"
  else
    control "6.2, 6.3" warn "rules written; a test container has no kernel audit so auditd does not run"
  fi
}

s_updates() {
  apt_install unattended-upgrades
  local f=/etc/apt/apt.conf.d/20auto-upgrades
  keep "$f"
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >"$f"
  control "1.2" applied "automatic security updates (unattended-upgrades, security channel only)"
}

s_fail2ban() {
  apt_install fail2ban
  local f=/etc/fail2ban/jail.d/siem.local
  keep "$f"
  cat >"$f" <<EOF
[DEFAULT]
bantime = 1h
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1 $(plan_opt trusted_cidr)
[sshd]
enabled = true
backend = systemd
EOF
  if can_kernel; then svc_start fail2ban; control "5.1 (supplement)" applied "fail2ban blocks SSH password guessing (trusted range exempt)"
  else control "5.1 (supplement)" warn "fail2ban configured; it cannot run in a test container"; fi
}

s_apparmor() {
  apt_install apparmor apparmor-utils
  if can_kernel && aa-status --enabled 2>/dev/null; then
    control "1.3.1, 1.3.2" applied "AppArmor enabled, profiles in enforce mode as Ubuntu ships them"
  else
    control "1.3.1" warn "AppArmor is not enabled on this kernel (check apparmor=1 security=apparmor in GRUB)"
  fi
}

s_services() {
  local p removed=()
  for p in avahi-daemon cups rpcbind xinetd telnet rsh-client talk nis tftp ftp; do
    if pkg_installed "$p"; then apt-get purge -y -qq "$p" && removed+=("$p"); fi
  done
  printf '%s\n' "${removed[@]}" >>"$HB/removed-packages.txt"
  control "2.1, 2.2" applied "removed unneeded services and clients: ${removed[*]:-no packages}"
}

s_accounts() {
  keep /etc/login.defs /etc/profile.d/60-siem-umask.sh
  sed -i -E 's/^#?\s*PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/; s/^#?\s*PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/; s/^#?\s*PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs
  echo 'umask 027' >/etc/profile.d/60-siem-umask.sh
  chmod 644 /etc/profile.d/60-siem-umask.sh
  chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true
  chown root:shadow /etc/shadow /etc/gshadow 2>/dev/null || true
  chmod 644 /etc/passwd /etc/group
  control "5.4.1, 5.4.2, 7.1" applied "password expiry 365 days, umask 027 for login shells, account file permissions"
}

# ufw_plan: the UFW and DOCKER-USER rules for this machine, one per line, from the port classes the bootstrap
# server gave (cluster / intake / admin; loopback-only ports are never opened):
#   ssh PORT SOURCE | allow PORT/PROTO SOURCE COMMENT | docker PORT SOURCE | vrrp SOURCE
ufw_plan() {
  python3 - "$SIEM_ETC/node.json" "$BOOT_URL" "$(ssh_port)" \
    "$(ss -Htn state established 2>/dev/null | awk '{print $4" "$5}')" <<'PY'
import ipaddress, json, sys
from urllib.parse import urlparse
node = json.load(open(sys.argv[1]))
opts = node.get("options", {})
sp = sys.argv[3] or "22"

def net(x):
    try:
        n = ipaddress.ip_network(str(x).strip(), strict=False)
        return str(n) if n.version == 4 else ""
    except ValueError:
        return ""

trusted = net(opts.get("trusted_cidr")) or "10.0.0.0/8"
cluster = net(opts.get("cluster_cidr")) or trusted
admin = net(opts.get("admin_cidr")) or net((node.get("firewall") or {}).get("admin_cidr")) or ""
pc = node.get("port_classes") or {"cluster": [9100], "intake": [], "admin": node.get("open_ports", [])}
srcs = {"cluster": cluster, "intake": trusted, "admin": admin or trusted}
if admin:
    # SSH only from the admin network, the cluster, the bootstrap server and the sessions open right now
    keep = {admin, cluster}
    boot = urlparse(sys.argv[2]).hostname or ""
    if net(boot):
        keep.add(net(boot))
    for line in sys.argv[4].splitlines():
        try:
            local, peer = line.split()
        except ValueError:
            continue
        if local.rsplit(":", 1)[-1] == sp and net(peer.rsplit(":", 1)[0].strip("[]")):
            keep.add(net(peer.rsplit(":", 1)[0].strip("[]")))
    for s in sorted(keep):
        print(f"ssh {sp} {s}")
else:
    print(f"ssh {sp} any")
roles = node.get("roles", {})
if any(r in roles and net(opts.get(o) or "") for r, o in (("log-pipeline", "intake_vip"), ("wazuh-dashboard", "dashboard_vip"))):
    print(f"vrrp {cluster}")   # keepalived adverts between the machines sharing a floating address
for cls in ("cluster", "intake", "admin"):
    for port in pc.get(cls, []):
        print(f"allow {port}/tcp {srcs[cls]} siem-{cls}")
        print(f"docker {port} {srcs[cls]}")
        if cls == "intake" and port in (53, 514, 5514):
            print(f"allow {port}/udp {srcs[cls]} siem-{cls}")
PY
}

s_firewall() {
  apt_install ufw
  keep /etc/default/ufw /etc/ufw/after.rules /etc/ufw/user.rules /etc/ufw/user6.rules
  local kind a b c d plan
  plan="$(ufw_plan)" || die "Could not build the firewall rules"
  echo "$plan"
  ufw --force reset >/dev/null 2>&1 || true
  ufw default deny incoming
  ufw default allow outgoing
  while read -r kind a b c d; do
    case "$kind" in
      ssh) if [[ "$b" == any ]]; then ufw allow "$a/tcp" comment "SSH (kept open to avoid lock-out)"
           else ufw allow from "$b" to any port "$a" proto tcp comment "SSH"; fi ;;
      allow) ufw allow from "$b" to any port "${a%/*}" proto "${a#*/}" comment "$c" ;;
    esac
  done <<<"$plan"
  vrrp_ufw_apply "$(awk '$1=="vrrp"{print $2; exit}' <<<"$plan")"
  if docker_mode; then
    sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="DROP"/' /etc/default/ufw
    # Ports published by Docker bypass UFW: in DOCKER-USER, a new connection from outside reaches a published
    # port only from the network of that port's class (matched on the original destination port). The block is
    # rewritten on every run, so a re-run or an upgrade never leaves stale rules.
    local ext; ext="$(ip -4 route show default | awk '{print $5; exit}')"
    sed -i '/^# siem-installer DOCKER-USER BEGIN/,/^# siem-installer DOCKER-USER END/d' /etc/ufw/after.rules
    sed -i '/^# siem-installer DOCKER-USER: container ports/,/^COMMIT$/d' /etc/ufw/after.rules   # block of 0.2.x
    {
      echo "# siem-installer DOCKER-USER BEGIN"
      echo "*filter"
      echo ":DOCKER-USER - [0:0]"
      echo "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN"
      while read -r kind a b c d; do
        [[ "$kind" == docker ]] && echo "-A DOCKER-USER -i $ext -p tcp -m conntrack --ctorigdstport $a -s $b -j RETURN"
      done <<<"$plan"
      echo "-A DOCKER-USER -i $ext -m conntrack --ctstate NEW -j DROP"
      echo "-A DOCKER-USER -j RETURN"
      echo "COMMIT"
      echo "# siem-installer DOCKER-USER END"
    } >>/etc/ufw/after.rules
    control "4.x + Docker 5.x" applied "Docker publishes ports around UFW, so DOCKER-USER filters them by port class too"
  fi
  local summary; summary="$(grep -c '^allow' <<<"$plan") port rules, SSH from $(awk '$1=="ssh"{print $3}' <<<"$plan" | paste -sd, )"
  if can_kernel; then
    ufw --force enable
    control "4.1, 4.2" applied "UFW: deny all inbound; cluster ports from the cluster network, log intake from the log sources, web UIs from the admin network ($summary)"
  else
    control "4.1, 4.2" warn "UFW rules prepared but not enabled in a test container (the host's iptables stay untouched): $summary"
  fi
}

s_docker_daemon() {
  if ! docker_mode; then
    control "Docker 2.x" skipped "the node does not run Docker"
    return 0
  fi
  local f=/etc/docker/daemon.json
  keep "$f"
  mkdir -p /etc/docker
  python3 - "$f" <<'PY'
import json, os, sys
p = sys.argv[1]
d = json.load(open(p)) if os.path.exists(p) and os.path.getsize(p) else {}
d.update({
    "icc": False,                       # CIS Docker 2.2: no traffic between containers on the default bridge
    "live-restore": True,               # 2.15
    "userland-proxy": False,            # 2.16
    "log-driver": "json-file",          # 2.13 + log size limits
    "log-opts": {"max-size": "50m", "max-file": "5"},
    "default-ulimits": {"nofile": {"Name": "nofile", "Hard": 1048576, "Soft": 1048576}},
})
json.dump(d, open(p, "w"), indent=2)
PY
  chmod 644 "$f"
  control "Docker 2.2, 2.13, 2.15, 2.16" applied "daemon.json: icc=false, live-restore, userland-proxy off, log limits"
  control "Docker 2.10 (userns-remap)" skipped "breaks volume permissions of MISP, Shuffle, Greenbone; enable by hand if needed"
  control "Docker 2.18 (no-new-privileges)" skipped "some images (MISP, Greenbone) need setuid inside; set per container"
  if command -v docker >/dev/null && can_kernel; then svc_start docker; fi
}

role_health() {
  hc "sshd configuration valid (sshd -t)" bash -c "install -d -m 0755 /run/sshd; sshd -t"
  hc "CIS SSH configuration in place" test -f /etc/ssh/sshd_config.d/00-siem-cis.conf
  hc "CIS kernel parameters written" test -f /etc/sysctl.d/60-siem-cis.conf
  hc "CIS audit rules written" test -f /etc/audit/rules.d/50-siem-cis.rules
  hc "automatic security updates enabled" grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades
  hc "undo script present" test -x /usr/local/sbin/siem-hardening-undo
  if can_kernel; then
    hc "net.ipv4.conf.all.accept_redirects = 0" bash -c '[ "$(sysctl -n net.ipv4.conf.all.accept_redirects)" = 0 ]'
    hc_svc auditd
    hc_svc fail2ban
    hc "UFW is active" bash -c 'ufw status | grep -q "Status: active"'
  else
    hc "kernel/iptables part (test_mode: skipped inside a container)" true
  fi
}
