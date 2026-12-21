#!/usr/bin/env bash
# GoPhish (MIT): email phishing exercises. Note: last release 0.12.1 (2022), the project is barely maintained;
# run it on the internal network only. Admin page 127.0.0.1:3333 (SSH tunnel), phishing page on port 8091.
# shellcheck disable=SC2034
STEPS=(download config service)
D=/opt/gophish
s_download() {
  [[ -x "$D/gophish" ]] && return 0
  apt_install unzip
  url_exists "$GOPHISH_URL" || die "$GOPHISH_URL not found"
  download "$GOPHISH_URL" /tmp/gophish.zip
  mkdir -p "$D"; unzip -oq /tmp/gophish.zip -d "$D"; rm -f /tmp/gophish.zip; chmod 755 "$D/gophish"
}
s_config() {
  python3 - "$D/config.json" <<'PY'
import json, sys
p = sys.argv[1]; c = json.load(open(p))
c["admin_server"]["listen_url"] = "127.0.0.1:3333"
c["phish_server"]["listen_url"] = "0.0.0.0:8091"
json.dump(c, open(p, "w"), indent=2)
PY
  id gophish >/dev/null 2>&1 || useradd --system --home-dir "$D" --shell /usr/sbin/nologin gophish
  chown -R gophish:gophish "$D"
}
s_service() {
  cat >/etc/systemd/system/gophish.service <<UNIT
[Unit]
Description=GoPhish (siem-installer)
After=network-online.target
[Service]
User=gophish
WorkingDirectory=$D
ExecStart=$D/gophish
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
  svc_start gophish
  wait_port 3333 120
  publish_fact gophish "admin https://127.0.0.1:3333 on $(my_ip) through an SSH tunnel; the temporary admin password is printed in journalctl -u gophish"
}
role_health() { hc_svc gophish; hc_port 3333; hc_port 8091; }
