#!/usr/bin/env bash
# OpenCanary: fake FTP, Telnet, HTTP and MySQL services. Every connection is logged as JSON for the Wazuh agent to send (high-level alert).
# shellcheck disable=SC2034
STEPS=(venv config service agent_config)
V=/opt/opencanary

s_venv() {
  apt_install python3-venv python3-dev build-essential libssl-dev libffi-dev libpcap-dev
  [[ -x "$V/bin/python" ]] || python3 -m venv "$V"
  "$V/bin/pip" install -q --upgrade pip
  "$V/bin/pip" install -q "opencanary==${OPENCANARY_VERSION}"
}

s_config() {
  mkdir -p /etc/opencanaryd
  python3 - "$(role_name opencanary)" <<'PY'
import json, sys
cfg = {
  "device.node_id": sys.argv[1],
  "ip.ignorelist": [],
  "logtype.ignorelist": [],
  "logger": {"class": "PyLogger", "kwargs": {"formatters": {"plain": {"format": "%(message)s"}},
    "handlers": {"file": {"class": "logging.FileHandler", "filename": "/var/log/opencanary.log"}}}},
  "ftp.enabled": True, "ftp.port": 21, "ftp.banner": "FTP server ready",
  "telnet.enabled": True, "telnet.port": 23, "telnet.banner": "", "telnet.honeycreds": [],
  "http.enabled": True, "http.port": 80, "http.banner": "Apache/2.4.58 (Ubuntu)", "http.skin": "nasLogin",
  "mysql.enabled": True, "mysql.port": 3306, "mysql.banner": "8.0.36",
  "ssh.enabled": False, "smb.enabled": False, "rdp.enabled": False, "snmp.enabled": False,
  "portscan.enabled": False,
}
json.dump(cfg, open("/etc/opencanaryd/opencanary.conf", "w"), indent=2)
PY
}

s_service() {
  cat >/etc/systemd/system/opencanary.service <<UNIT
[Unit]
Description=OpenCanary honeypot (siem-installer)
After=network-online.target
[Service]
ExecStart=$V/bin/opencanaryd --dev
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
  svc_start opencanary
  wait_port 21 60
}

s_agent_config() {
  agent_dropin opencanary <<'XML'
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/opencanary.log</location>
    <label key="source">opencanary</label>
  </localfile>
XML
}

role_health() {
  hc_svc opencanary
  hc_port 21; hc_port 23; hc_port 80; hc_port 3306
}
