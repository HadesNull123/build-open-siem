#!/usr/bin/env bash
# GoPhish (MIT): diễn tập lừa đảo qua email. Lưu ý: bản phát hành cuối 0.12.1 (2022), dự án ít được duy trì;
# chỉ chạy trong mạng nội bộ. Trang quản trị 127.0.0.1:3333 (SSH tunnel), trang lừa đảo cổng 8091.
# shellcheck disable=SC2034
STEPS=(download config service)
D=/opt/gophish
s_download() {
  [[ -x "$D/gophish" ]] && return 0
  apt_install unzip
  url_exists "$GOPHISH_URL" || die "Không thấy $GOPHISH_URL"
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
  publish_fact gophish "admin https://127.0.0.1:3333 trên $(my_ip) qua SSH tunnel; mật khẩu admin tạm in trong journalctl -u gophish"
}
role_health() { hc_svc gophish; hc_port 3333; hc_port 8091; }
