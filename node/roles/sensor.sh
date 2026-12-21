#!/usr/bin/env bash
# Cảm biến mạng: Suricata (IDS, luật ET Open) + Zeek (log giao thức). Wazuh agent đọc eve.json và log Zeek.
# Card mạng nhận bản sao lưu lượng (SPAN/TAP/Traffic Mirroring) đặt bằng biến SIEM_SENSOR_IFACE khi chạy install.sh;
# không đặt thì dùng card có route mặc định (chỉ hợp cho thử nghiệm).
# shellcheck disable=SC2034
STEPS=(iface suricata rules zeek agent_config)

iface() { cat "$SIEM_STATE/sensor/iface"; }

s_iface() {
  local i="${SIEM_SENSOR_IFACE:-}"
  [[ -n "$i" ]] || i="$(ip -4 route show default | awk '{print $5; exit}')"
  ip link show "$i" >/dev/null || die "Không có card mạng $i"
  echo "$i" >"$SIEM_STATE/sensor/iface"
  ip link set "$i" promisc on || true
  note "Cảm biến nghe trên card $i"
}

s_suricata() {
  if ! pkg_installed suricata; then
    apt_install software-properties-common
    add-apt-repository -y ppa:oisf/suricata-stable
    apt_update
    apt_install suricata jq
  fi
  local i cidr y=/etc/suricata/suricata.yaml
  i="$(iface)"; cidr="$(plan_opt trusted_cidr)"
  sed -i "s|^IFACE=.*|IFACE=$i|" /etc/default/suricata 2>/dev/null || true
  # af-packet: thay card đầu tiên trong mục af-packet
  python3 - "$y" "$i" "$cidr" <<'PY'
import re, sys
y, iface, cidr = sys.argv[1:]
s = open(y).read()
s = re.sub(r"(af-packet:\s*\n\s*- interface: )\S+", r"\g<1>" + iface, s, count=1)
s = re.sub(r'HOME_NET: "\[.*?\]"', f'HOME_NET: "[{cidr}]"', s, count=1)
s = re.sub(r"community-id: false", "community-id: true", s)
open(y, "w").write(s)
PY
}

s_rules() {
  suricata-update --no-test || suricata-update
  suricata -T -c /etc/suricata/suricata.yaml -v
  svc_start suricata
}

s_zeek() {
  if [[ ! -x /opt/zeek/bin/zeekctl ]]; then
    local v; v="$(. /etc/os-release && echo "$VERSION_ID")"
    curl -fsSL "https://download.opensuse.org/repositories/security:zeek/xUbuntu_${v}/Release.key" \
      | gpg --dearmor --yes -o /usr/share/keyrings/zeek.gpg
    echo "deb [signed-by=/usr/share/keyrings/zeek.gpg] http://download.opensuse.org/repositories/security:/zeek/xUbuntu_${v}/ /" \
      >/etc/apt/sources.list.d/zeek.list
    apt_update
    apt_install "$ZEEK_PKG"
  fi
  sed -i "s|^interface=.*|interface=$(iface)|" /opt/zeek/etc/node.cfg
  grep -q 'policy/tuning/json-logs' /opt/zeek/share/zeek/site/local.zeek \
    || echo '@load policy/tuning/json-logs.zeek' >>/opt/zeek/share/zeek/site/local.zeek
  cat >/etc/systemd/system/zeek.service <<'UNIT'
[Unit]
Description=Zeek network monitor (siem-installer)
After=network-online.target
[Service]
Type=forking
ExecStartPre=/opt/zeek/bin/zeekctl install
ExecStart=/opt/zeek/bin/zeekctl start
ExecStop=/opt/zeek/bin/zeekctl stop
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
  /opt/zeek/bin/zeekctl install
  svc_start zeek
  echo '*/5 * * * * root /opt/zeek/bin/zeekctl cron' >/etc/cron.d/zeek
}

s_agent_config() {
  agent_dropin sensor <<'XML'
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/suricata/eve.json</location>
  </localfile>
  <localfile>
    <log_format>json</log_format>
    <location>/opt/zeek/logs/current/*.log</location>
  </localfile>
XML
}

role_health() {
  # Sự kiện thử: trang testmynids.org trả nội dung khớp luật ET/GPL "id check returned root"
  curl -s --max-time 10 http://testmynids.org/uid/index.html >/dev/null 2>&1 || true
  kv_put "e2e/sensor/$(hostname -s)" "id check returned root"
  hc_svc suricata
  hc "Suricata đã nạp luật" test -s /var/lib/suricata/rules/suricata.rules
  hc "eve.json có ghi mới trong 15 phút" bash -c 'test -n "$(find /var/log/suricata/eve.json -mmin -15 2>/dev/null)"'
  hc "Zeek đang chạy" bash -c '/opt/zeek/bin/zeekctl status | grep -q running'
}
