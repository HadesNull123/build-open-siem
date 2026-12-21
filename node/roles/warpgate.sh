#!/usr/bin/env bash
# Warpgate (Apache 2.0): privileged access gateway for SSH/HTTP/MySQL/PostgreSQL with session recording.
# After the install, wire login through Keycloak (OIDC) in the Warpgate UI.
# shellcheck disable=SC2034
STEPS=(download setup service)
CFG=/etc/warpgate.yaml

s_download() {
  if [[ ! -x /usr/local/bin/warpgate ]]; then
    url_exists "$WARPGATE_URL" || die "$WARPGATE_URL not found, fix WARPGATE_* in versions.env"
    download "$WARPGATE_URL" /usr/local/bin/warpgate
    chmod 755 /usr/local/bin/warpgate
  fi
  warpgate version || warpgate --version || true
}

s_setup() {
  [[ -s "$CFG" ]] && { echo "$CFG already exists"; return 0; }
  mkdir -p /var/lib/warpgate
  local pw; pw="$(need_secret warpgate/admin_password 24)"
  # unattended-setup: parameter names can differ between releases, see "warpgate unattended-setup --help"
  if ! WARPGATE_ADMIN_PASSWORD="$pw" warpgate --config "$CFG" unattended-setup \
      --data-path /var/lib/warpgate --http-port 8888 --ssh-port 2222 --record-sessions; then
    warpgate --config "$CFG" unattended-setup --help || true
    die "Warpgate unattended-setup failed. Run by hand: warpgate --config $CFG setup, then run the script again."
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
  hc "Warpgate UI answers" bash -c "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8888/ | grep -qE '^(200|302|401)$'"
}
