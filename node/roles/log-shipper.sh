#!/usr/bin/env bash
# Gửi log của máy này tới forwarder đã chọn khi cài (Vector, syslog qua TLS 6514) bằng rsyslog có sẵn của Ubuntu.
# Đọc cả các file log mà vai trò khác khai báo (agent.d/*.xml), nên Suricata, OpenCanary, Prowler... đều đi theo.
# shellcheck disable=SC2034
STEPS=(wait_forwarder tls rsyslog)

fwd_name() { json_get "$SIEM_ETC/node.json" "d['log_shipping']['via']"; }

s_wait_forwarder() {
  local n; n="$(fwd_name)"
  note "Chờ forwarder $n sẵn sàng"
  kv_wait "forwarder/$n/ready" 21600 >"$SIEM_STATE/log-shipper/target"
  cat "$SIEM_STATE/log-shipper/target"
}

s_tls() {
  apt_install rsyslog rsyslog-gnutls
  ensure_node_cert
  install -d -m 750 -o root -g syslog /etc/rsyslog.d/tls
  install -m 644 "$SIEM_TLS/ca.crt" /etc/rsyslog.d/tls/ca.crt
  install -m 644 "$SIEM_TLS/node.crt" /etc/rsyslog.d/tls/node.crt
  install -m 640 -o root -g syslog "$SIEM_TLS/node.key" /etc/rsyslog.d/tls/node.key
}

s_rsyslog() {
  local target host port
  target="$(cat "$SIEM_STATE/log-shipper/target")"; host="${target%:*}"; port="${target##*:}"
  touch /var/log/siem-e2e.log; chmod 640 /var/log/siem-e2e.log
  {
    echo '# Sinh bởi siem-installer: gửi log tới forwarder qua TLS'
    echo 'global(DefaultNetstreamDriverCAFile="/etc/rsyslog.d/tls/ca.crt"'
    echo '       DefaultNetstreamDriverCertFile="/etc/rsyslog.d/tls/node.crt"'
    echo '       DefaultNetstreamDriverKeyFile="/etc/rsyslog.d/tls/node.key")'
    echo 'module(load="imfile")'
    echo 'input(type="imfile" File="/var/log/siem-e2e.log" Tag="siem-e2e:")'
    # Các file do vai trò khác khai báo cho Wazuh agent
    python3 - "$SIEM_ETC/agent.d" <<'PY'
import glob, os, re, sys
for f in sorted(glob.glob(os.path.join(sys.argv[1], "*.xml"))):
    for loc in re.findall(r"<location>([^<]+)</location>", open(f).read()):
        tag = os.path.basename(f)[:-4]
        print(f'input(type="imfile" File="{loc}" Tag="{tag}:")')
PY
    cat <<CONF
*.* action(type="omfwd" target="$host" port="$port" protocol="tcp"
           StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="x509/certvalid"
           queue.type="LinkedList" queue.filename="siem_fwd" queue.maxDiskSpace="1g"
           queue.saveOnShutdown="on" action.resumeRetryCount="-1")
CONF
  } >/etc/rsyslog.d/60-siem-forward.conf
  rsyslogd -N1 -f /etc/rsyslog.conf
  svc_start rsyslog
}

emit_e2e() {
  local n; n="$(e2e_nonce)"
  printf '%s %s siem-e2e: SIEM-E2E-TEST nonce=%s source=log-shipper via=%s\n' \
    "$(date '+%b %e %H:%M:%S')" "$(hostname -s)" "$n" "$(fwd_name)" >>/var/log/siem-e2e.log
  kv_put "e2e/log-shipper/$(hostname -s)" "$n"
}

role_health() {
  local target; target="$(cat "$SIEM_STATE/log-shipper/target" 2>/dev/null)"
  emit_e2e
  hc_svc rsyslog
  hc "kết nối TLS tới forwarder $(fwd_name) ($target)" bash -c "ss -Htn state established dst ${target%:*} | grep -q ':${target##*:}'"
}
