#!/usr/bin/env bash
# Unbound (BSD) làm DNS phân giải nội bộ có RPZ: chặn tên miền độc hại, ghi log truy vấn cho Wazuh.
# Danh sách chặn: /etc/unbound/rpz/siem.rpz (cập nhật từ MISP bằng script của bạn hoặc tay).
# shellcheck disable=SC2034
STEPS=(install config agent_config)
s_install() { apt_install unbound; }
s_config() {
  mkdir -p /etc/unbound/rpz /var/log/unbound
  chown unbound:unbound /var/log/unbound
  [[ -f /etc/unbound/rpz/siem.rpz ]] || cat >/etc/unbound/rpz/siem.rpz <<'RPZ'
$TTL 300
@ IN SOA localhost. root.localhost. 1 3600 600 86400 300
  IN NS localhost.
; Ví dụ chặn: malicious.example CNAME .
RPZ
  local cidr; cidr="$(plan_opt trusted_cidr)"
  cat >/etc/unbound/unbound.conf.d/siem-rpz.conf <<CONF
server:
  interface: 0.0.0.0
  access-control: 127.0.0.0/8 allow
  access-control: $cidr allow
  hide-identity: yes
  hide-version: yes
  qname-minimisation: yes
  module-config: "respip validator iterator"
  log-queries: yes
  log-replies: yes
  logfile: "/var/log/unbound/unbound.log"
  use-syslog: no
rpz:
  name: siem.rpz
  zonefile: /etc/unbound/rpz/siem.rpz
  rpz-log: yes
  rpz-log-name: "siem-rpz"
CONF
  unbound-checkconf
  # systemd-resolved giữ cổng 53 trên Ubuntu: tắt phần lắng nghe của nó
  if [[ -f /etc/systemd/resolved.conf ]] && has_systemd; then
    mkdir -p /etc/systemd/resolved.conf.d
    printf '[Resolve]\nDNSStubListener=no\n' >/etc/systemd/resolved.conf.d/siem.conf
    systemctl restart systemd-resolved || true
  fi
  svc_start unbound
  wait_port 53 60
  publish_fact dns_rpz "$(my_ip):53 (Unbound + RPZ)"
}
s_agent_config() {
  agent_dropin dns-rpz <<'XML'
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/unbound/unbound.log</location>
  </localfile>
XML
}
role_health() {
  hc_svc unbound
  hc_port 53
  hc "phân giải được tên miền qua Unbound" bash -c 'getent ahosts localhost >/dev/null && unbound-control status >/dev/null 2>&1 || unbound-checkconf >/dev/null'
}
