#!/usr/bin/env bash
# Rspamd (Apache 2.0) + ClamAV (GPLv2) lọc thư rác/mã độc cho MTA, parsedmarc (Apache 2.0) đọc báo cáo DMARC.
# Nối MTA (Postfix...) vào Rspamd bằng milter 127.0.0.1:11332 (xem README). parsedmarc cần hộp thư nhận báo cáo:
# điền /etc/parsedmarc.ini rồi bật siem-parsedmarc.timer.
# shellcheck disable=SC2034
STEPS=(packages rspamd_av parsedmarc agent_config)
s_packages() { apt_install rspamd redis-server clamav clamav-daemon clamav-freshclam python3-venv; }
s_rspamd_av() {
  mkdir -p /etc/rspamd/local.d
  cat >/etc/rspamd/local.d/antivirus.conf <<'CONF'
clamav {
  action = "reject";
  scan_mime_parts = true;
  symbol = "CLAM_VIRUS";
  type = "clamav";
  servers = "/var/run/clamav/clamd.ctl";
}
CONF
  freshclam --quiet || true
  svc_start clamav-daemon || true
  svc_start redis-server
  rspamadm configtest
  svc_start rspamd
}
s_parsedmarc() {
  [[ -x /opt/parsedmarc/bin/parsedmarc ]] || { python3 -m venv /opt/parsedmarc; /opt/parsedmarc/bin/pip install -q parsedmarc; }
  [[ -f /etc/parsedmarc.ini ]] || cat >/etc/parsedmarc.ini <<'INI'
; Điền hộp thư nhận báo cáo DMARC (rua) rồi: systemctl enable --now siem-parsedmarc.timer
[general]
save_aggregate = True
save_forensic = True
output = /var/log/parsedmarc
[imap]
host = imap.example.com
user = dmarc@example.com
password = CHANGE_ME
INI
  chmod 600 /etc/parsedmarc.ini; mkdir -p /var/log/parsedmarc
  cat >/etc/systemd/system/siem-parsedmarc.service <<'UNIT'
[Unit]
Description=parsedmarc (siem-installer)
[Service]
Type=oneshot
ExecStart=/opt/parsedmarc/bin/parsedmarc -c /etc/parsedmarc.ini
UNIT
  cat >/etc/systemd/system/siem-parsedmarc.timer <<'UNIT'
[Timer]
OnCalendar=hourly
[Install]
WantedBy=timers.target
UNIT
  integration "parsedmarc -> Wazuh (báo cáo DMARC)" mail-security wazuh-server manual "Điền /etc/parsedmarc.ini rồi bật siem-parsedmarc.timer"
}
s_agent_config() {
  agent_dropin mail-security <<'XML'
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/parsedmarc/*.json</location>
  </localfile>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/rspamd/rspamd.log</location>
  </localfile>
XML
}
role_health() {
  hc_svc rspamd
  hc_svc clamav-daemon
  hc "Rspamd nối được ClamAV" bash -c 'rspamadm configtest >/dev/null && test -S /var/run/clamav/clamd.ctl'
  hc "parsedmarc cài được" /opt/parsedmarc/bin/parsedmarc --version
}
