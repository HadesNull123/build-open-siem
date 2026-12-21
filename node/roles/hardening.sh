#!/usr/bin/env bash
# Hardening hệ điều hành theo CIS Ubuntu Linux Benchmark (mặc định Level 1, tuỳ chọn Level 2), chạy TRƯỚC khi
# cài thành phần. Mỗi bước ghi số mục CIS tham chiếu (theo nhóm mục của benchmark Ubuntu 22.04/24.04; số mục cụ thể
# có thể lệch giữa các phiên bản benchmark). Mọi file bị sửa được sao lưu; hoàn tác bằng /usr/local/sbin/siem-hardening-undo.
#
# Chống tự khoá: luôn mở cổng SSH đang dùng, kiểm tra "sshd -t" trước khi nạp, không tắt đăng nhập bằng mật khẩu
# trừ khi đã có SSH key và người cài chọn --ssh-key-only.
#
# Chế độ Docker (node có vai trò chạy bằng Docker hoặc chọn --deploy-mode docker): tự bỏ qua các mục CIS làm Docker
# hỏng (ip_forward, chặn FORWARD, cấm module overlay/br_netfilter) và áp các mục CIS Docker Benchmark thay thế.
# shellcheck disable=SC2034
STEPS=(lynis_before backup kernel_modules sysctl ssh auditd updates fail2ban apparmor services accounts firewall docker_daemon)

HB="$SIEM_STATE/hardening"
MANIFEST="$HB/manifest.tsv"      # loại<TAB>đường dẫn (backup|created)
CONTROLS="$HB/controls.tsv"      # mục CIS<TAB>trạng thái<TAB>ghi chú

level() { local l; l="$(json_get "$SIEM_ETC/node.json" "d.get('hardening',{}).get('level',1)")"; echo "${l:-1}"; }
docker_mode() { [[ "$(json_get "$SIEM_ETC/node.json" "d.get('deploy_mode','native')")" == docker ]]; }
test_mode() { [[ "$(plan_opt test_mode)" == True ]]; }
ssh_key_only() { [[ "$(json_get "$SIEM_ETC/node.json" "d.get('hardening',{}).get('ssh_key_only',False)")" == True ]]; }

control() { # control "CIS x.y" applied|skipped|warn "ghi chú"
  mkdir -p "$HB"
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$CONTROLS"
  case "$2" in
    applied) echo "[CIS $1] áp dụng: $3" ;;
    skipped) echo "[CIS $1] BỎ QUA: $3"; report warn "CIS $1 bỏ qua: $3" ;;
    *) echo "[CIS $1] $2: $3" ;;
  esac
}
# Sao lưu file trước khi sửa (một lần cho mỗi file)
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
can_kernel() { has_systemd && ! test_mode; }   # container thử nghiệm không đổi được kernel/iptables

lynis_score() { lynis audit system --quick --no-colors 2>/dev/null | awk -F'[: ]+' '/Hardening index/{print $4; exit}'; }

s_lynis_before() {
  apt_install lynis
  local s; s="$(lynis_score || true)"
  mkdir -p "$HB"; echo "${s:-?}" >"$HB/lynis-before"
  note "Điểm Lynis trước hardening: ${s:-không đo được}"
  kv_put "hardening/$(hostname -s)/lynis_before" "${s:-?}"
}

s_backup() {
  mkdir -p "$HB"; chmod 700 "$HB"
  : >"$CONTROLS"
  cat >/usr/local/sbin/siem-hardening-undo <<EOF
#!/usr/bin/env bash
# Hoàn tác hardening của siem-installer: khôi phục file đã sao lưu, xoá file đã tạo, tắt ufw.
set -u
HB="$HB"
[[ \$(id -u) == 0 ]] || { echo "Cần root"; exit 1; }
read -r -p "Hoàn tác toàn bộ hardening trên máy này? (yes/no) " a; [[ "\$a" == yes ]] || exit 1
command -v ufw >/dev/null && ufw --force disable
tac "\$HB/manifest.tsv" | while IFS=\$'\t' read -r kind path; do
  case "\$kind" in
    backup) cp -a "\$HB/backup\$path" "\$path" && echo "khôi phục \$path" ;;
    created) rm -rf "\$path" && echo "xoá \$path" ;;
  esac
done
sysctl --system >/dev/null 2>&1
command -v augenrules >/dev/null && augenrules --load >/dev/null 2>&1
systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null
systemctl restart auditd fail2ban 2>/dev/null
echo "Xong. Gói đã gỡ (nếu có) xem trong \$HB/removed-packages.txt"
EOF
  chmod 700 /usr/local/sbin/siem-hardening-undo
  control "0" applied "sao lưu vào $HB, hoàn tác bằng siem-hardening-undo"
}

s_kernel_modules() {
  local f=/etc/modprobe.d/60-siem-cis.conf m mods=(cramfs freevxfs hfs hfsplus jffs2 udf)
  (( $(level) >= 2 )) && mods+=(usb-storage)
  keep "$f"
  : >"$f"
  for m in "${mods[@]}"; do printf 'install %s /bin/false\nblacklist %s\n' "$m" "$m" >>"$f"; done
  control "1.1.1" applied "cấm nạp module hệ thống file ít dùng: ${mods[*]}"
  if docker_mode; then
    control "1.1.1 (overlay, br_netfilter)" skipped "chế độ Docker: Docker cần overlay và br_netfilter"
  fi
}

s_sysctl() {
  local f=/etc/sysctl.d/60-siem-cis.conf
  keep "$f"
  cat >"$f" <<'EOF'
# siem-installer: CIS 3.3 (tham số mạng) và 1.5 (bảo vệ tiến trình)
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
    control "3.3.1 (ip_forward=0)" skipped "chế độ Docker: container cần chuyển tiếp gói (net.ipv4.ip_forward=1)"
  else
    printf 'net.ipv4.ip_forward = 0\nnet.ipv6.conf.all.forwarding = 0\n' >>"$f"
    control "3.3.1" applied "tắt chuyển tiếp gói IPv4/IPv6"
  fi
  if can_kernel; then
    sysctl -p "$f" >/dev/null
    control "3.3, 1.5" applied "tham số kernel mạng, ASLR, ptrace, core dump"
  else
    sysctl -p "$f" >/dev/null 2>&1 || true
    control "3.3, 1.5" warn "đã ghi $f; container thử nghiệm không áp được vào kernel"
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
  echo "Hệ thống được giám sát. Chỉ người được phép mới được truy cập." >/etc/issue.net
  if ssh_key_only; then
    if has_admin_key; then
      pw_auth="PasswordAuthentication no"
      control "5.1 (PasswordAuthentication no)" applied "chỉ đăng nhập SSH bằng key"
    else
      control "5.1 (PasswordAuthentication no)" skipped "không thấy authorized_keys nào: giữ đăng nhập mật khẩu để tránh tự khoá"
    fi
  else
    control "5.1 (PasswordAuthentication no)" skipped "người cài không chọn --ssh-key-only"
  fi
  if (( $(level) >= 2 )) && has_admin_key && compgen -G "/home/*/.ssh/authorized_keys" >/dev/null; then
    root_login=no
  fi
  # Node Greenbone mở giao diện ở 127.0.0.1: cần SSH tunnel
  if json_get "$SIEM_ETC/node.json" "'greenbone' in d['roles']" | grep -q True; then
    fwd=local
    control "5.1 (AllowTcpForwarding no)" skipped "node Greenbone cần SSH tunnel tới 127.0.0.1:9392, chỉ cho chuyển tiếp local"
  fi
  cat >"$f" <<EOF
# siem-installer: CIS 5.1 (SSH Server). File này được nạp trước sshd_config chính.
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
    die "Cấu hình SSH mới không hợp lệ, đã gỡ để tránh khoá máy"
  fi
  chmod 600 /etc/ssh/sshd_config
  if has_systemd; then systemctl reload ssh 2>/dev/null || systemctl reload sshd; fi
  control "5.1" applied "SSH: PermitRootLogin $root_login, MaxAuthTries 4, mã hoá mạnh, banner, timeout phiên"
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
## CIS Docker Benchmark 1.1.x: giám sát Docker daemon và cấu hình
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
    control "Docker 1.1.3-1.1.18" applied "auditd giám sát Docker daemon, /var/lib/docker, /etc/docker"
  fi
  if (( $(level) >= 2 )); then
    echo "-e 2" >>"$f"
    control "6.3.3.x (-e 2)" applied "Level 2: khoá luật audit tới lần khởi động lại"
  fi
  sed -i 's/^max_log_file_action.*/max_log_file_action = keep_logs/' /etc/audit/auditd.conf
  if can_kernel; then
    augenrules --load
    svc_start auditd
    control "6.2, 6.3" applied "auditd bật, luật theo dõi thay đổi tài khoản, quyền, giờ, module kernel"
  else
    control "6.2, 6.3" warn "đã ghi luật; container thử nghiệm không có audit kernel nên không chạy auditd"
  fi
}

s_updates() {
  apt_install unattended-upgrades
  local f=/etc/apt/apt.conf.d/20auto-upgrades
  keep "$f"
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >"$f"
  control "1.2" applied "tự cài bản vá bảo mật (unattended-upgrades, chỉ kênh security)"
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
  if can_kernel; then svc_start fail2ban; control "5.1 (bổ trợ)" applied "fail2ban chặn dò mật khẩu SSH (bỏ qua dải tin cậy)"
  else control "5.1 (bổ trợ)" warn "đã cấu hình fail2ban; container thử nghiệm không chạy được"; fi
}

s_apparmor() {
  apt_install apparmor apparmor-utils
  if can_kernel && aa-status --enabled 2>/dev/null; then
    control "1.3.1, 1.3.2" applied "AppArmor bật, profile ở chế độ enforce theo mặc định Ubuntu"
  else
    control "1.3.1" warn "AppArmor chưa bật trên kernel này (kiểm tra apparmor=1 security=apparmor trong GRUB)"
  fi
}

s_services() {
  local p removed=()
  for p in avahi-daemon cups rpcbind xinetd telnet rsh-client talk nis tftp ftp; do
    if pkg_installed "$p"; then apt-get purge -y -qq "$p" && removed+=("$p"); fi
  done
  printf '%s\n' "${removed[@]}" >>"$HB/removed-packages.txt"
  control "2.1, 2.2" applied "gỡ dịch vụ và client không cần: ${removed[*]:-không có gói nào}"
}

s_accounts() {
  keep /etc/login.defs /etc/profile.d/60-siem-umask.sh
  sed -i -E 's/^#?\s*PASS_MAX_DAYS.*/PASS_MAX_DAYS   365/; s/^#?\s*PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/; s/^#?\s*PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs
  echo 'umask 027' >/etc/profile.d/60-siem-umask.sh
  chmod 644 /etc/profile.d/60-siem-umask.sh
  chmod 640 /etc/shadow /etc/gshadow 2>/dev/null || true
  chown root:shadow /etc/shadow /etc/gshadow 2>/dev/null || true
  chmod 644 /etc/passwd /etc/group
  control "5.4.1, 5.4.2, 7.1" applied "hạn mật khẩu 365 ngày, umask 027 cho shell đăng nhập, quyền file tài khoản"
}

s_firewall() {
  apt_install ufw
  keep /etc/default/ufw /etc/ufw/after.rules /etc/ufw/user.rules /etc/ufw/user6.rules
  local cidr sp p
  cidr="$(plan_opt trusted_cidr)"; sp="$(ssh_port)"; sp="${sp:-22}"
  ufw --force reset >/dev/null 2>&1 || true
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow "$sp/tcp" comment "SSH (giữ để không tự khoá)"
  ufw allow from "$cidr" to any port 9100 proto tcp comment "node_exporter"
  for p in $(json_get "$SIEM_ETC/node.json" "' '.join(str(x) for x in d.get('open_ports',[]))"); do
    ufw allow from "$cidr" to any port "$p" proto tcp comment "siem role"
  done
  if json_get "$SIEM_ETC/node.json" "'wazuh-server' in d['roles']" | grep -q True; then
    ufw allow from "$cidr" to any port 514 proto udp comment "syslog udp"
  fi
  if docker_mode; then
    sed -i 's/^DEFAULT_FORWARD_POLICY=.*/DEFAULT_FORWARD_POLICY="DROP"/' /etc/default/ufw
    # Cổng Docker công bố đi vòng qua UFW: chặn kết nối mới từ ngoài dải tin cậy bằng chuỗi DOCKER-USER
    if ! grep -q 'siem-installer DOCKER-USER' /etc/ufw/after.rules; then
      local ext; ext="$(ip -4 route show default | awk '{print $5; exit}')"
      cat >>/etc/ufw/after.rules <<EOF
# siem-installer DOCKER-USER: cổng container chỉ nhận kết nối từ $cidr
*filter
:DOCKER-USER - [0:0]
-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN
-A DOCKER-USER -i $ext -s $cidr -j RETURN
-A DOCKER-USER -i $ext -m conntrack --ctstate NEW -j DROP
-A DOCKER-USER -j RETURN
COMMIT
EOF
    fi
    control "4.x + Docker 5.x" applied "Docker công bố cổng vượt UFW nên lọc thêm ở DOCKER-USER theo dải tin cậy"
  fi
  if can_kernel; then
    ufw --force enable
    control "4.1, 4.2" applied "UFW: chặn mọi kết nối vào, mở SSH $sp, mở cổng vai trò cho $cidr"
  else
    control "4.1, 4.2" warn "đã soạn luật UFW nhưng không bật trong container thử nghiệm (để không chạm iptables của máy chủ)"
  fi
}

s_docker_daemon() {
  if ! docker_mode; then
    control "Docker 2.x" skipped "node không chạy Docker"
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
    "icc": False,                       # CIS Docker 2.2: chặn liên lạc giữa container trên bridge mặc định
    "live-restore": True,               # 2.15
    "userland-proxy": False,            # 2.16
    "log-driver": "json-file",          # 2.13 + giới hạn dung lượng log
    "log-opts": {"max-size": "50m", "max-file": "5"},
    "default-ulimits": {"nofile": {"Name": "nofile", "Hard": 1048576, "Soft": 1048576}},
})
json.dump(d, open(p, "w"), indent=2)
PY
  chmod 644 "$f"
  control "Docker 2.2, 2.13, 2.15, 2.16" applied "daemon.json: icc=false, live-restore, tắt userland-proxy, giới hạn log"
  control "Docker 2.10 (userns-remap)" skipped "làm hỏng quyền volume của MISP, Shuffle, Greenbone; bật tay nếu cần"
  control "Docker 2.18 (no-new-privileges)" skipped "một số image (MISP, Greenbone) cần setuid bên trong; đặt theo từng container"
  if command -v docker >/dev/null && can_kernel; then svc_start docker; fi
}

role_health() {
  hc "file sshd hợp lệ (sshd -t)" bash -c "install -d -m 0755 /run/sshd; sshd -t"
  hc "cấu hình SSH CIS đã đặt" test -f /etc/ssh/sshd_config.d/00-siem-cis.conf
  hc "tham số kernel CIS đã ghi" test -f /etc/sysctl.d/60-siem-cis.conf
  hc "luật audit CIS đã ghi" test -f /etc/audit/rules.d/50-siem-cis.rules
  hc "tự cập nhật bản vá bảo mật bật" grep -q 'Unattended-Upgrade "1"' /etc/apt/apt.conf.d/20auto-upgrades
  hc "có script hoàn tác" test -x /usr/local/sbin/siem-hardening-undo
  if can_kernel; then
    hc "net.ipv4.conf.all.accept_redirects = 0" bash -c '[ "$(sysctl -n net.ipv4.conf.all.accept_redirects)" = 0 ]'
    hc_svc auditd
    hc_svc fail2ban
    hc "UFW đang bật" bash -c 'ufw status | grep -q "Status: active"'
  else
    hc "phần kernel/iptables (test_mode: bỏ qua vì chạy trong container)" true
  fi
}
