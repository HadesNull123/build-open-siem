#!/usr/bin/env bash
# Warpgate (Apache 2.0): cổng truy cập đặc quyền SSH/HTTP/MySQL/PostgreSQL, ghi lại phiên.
# Sau khi cài, nối đăng nhập qua Keycloak (OIDC) trong giao diện Warpgate.
# shellcheck disable=SC2034
STEPS=(download setup service)
CFG=/etc/warpgate.yaml

s_download() {
  if [[ ! -x /usr/local/bin/warpgate ]]; then
    url_exists "$WARPGATE_URL" || die "Không thấy $WARPGATE_URL, sửa WARPGATE_* trong versions.env"
    download "$WARPGATE_URL" /usr/local/bin/warpgate
    chmod 755 /usr/local/bin/warpgate
  fi
  warpgate version || warpgate --version || true
}

s_setup() {
  [[ -s "$CFG" ]] && { echo "Đã có $CFG"; return 0; }
  mkdir -p /var/lib/warpgate
  local pw; pw="$(need_secret warpgate/admin_password 24)"
  # unattended-setup: tên tham số có thể khác giữa các bản, xem "warpgate unattended-setup --help"
  if ! WARPGATE_ADMIN_PASSWORD="$pw" warpgate --config "$CFG" unattended-setup \
      --data-path /var/lib/warpgate --http-port 8888 --ssh-port 2222 --record-sessions; then
    warpgate --config "$CFG" unattended-setup --help || true
    die "Không chạy được unattended-setup của Warpgate. Chạy tay: warpgate --config $CFG setup, rồi chạy lại script."
  fi
  chmod 600 "$CFG"
}

s_service() {
  cat >/etc/systemd/system/warpgate.service <<UNIT
[Unit]
Description=Warpgate (siem-installer)
After=network-online.target
[Service]
ExecStart=/usr/local/bin/warpgate --config $CFG run
Restart=always
[Install]
WantedBy=multi-user.target
UNIT
  svc_start warpgate
  wait_port 8888 60
  publish_fact warpgate_url "https://$(my_ip):8888/ (user admin, secrets/warpgate/admin_password)"
}

role_health() {
  hc_svc warpgate
  hc_port 8888
  hc_port 2222
  hc "giao diện Warpgate trả lời" bash -c "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8888/ | grep -qE '^(200|302|401)$'"
}
