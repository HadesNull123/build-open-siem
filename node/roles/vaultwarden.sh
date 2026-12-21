#!/usr/bin/env bash
# Vaultwarden (AGPL-3.0): password vault for the operations team, compatible with the Bitwarden apps. HTTPS on port 8447.
# Open signups are disabled; invite users from the /admin page with the ADMIN_TOKEN in the handover package.
# shellcheck disable=SC2034
STEPS=(docker files start)
D=/opt/siem/vaultwarden
s_docker() { install_docker; }
s_files() {
  mkdir -p "$D/data" "$D/tls"
  ensure_node_cert
  install -m 644 "$SIEM_TLS/node-chain.crt" "$D/tls/tls.crt"
  install -m 600 "$SIEM_TLS/node.key" "$D/tls/tls.key"
  local env="$D/.env"; (umask 077; touch "$env")
  env_secret "$env" ADMIN_TOKEN vaultwarden/admin_token 48
  cat >"$D/docker-compose.yml" <<YAML
services:
  vaultwarden:
    image: $VAULTWARDEN_IMAGE
    restart: unless-stopped
    environment:
      DOMAIN: "https://$(my_ip):8447"
      SIGNUPS_ALLOWED: "false"
      INVITATIONS_ALLOWED: "true"
      ADMIN_TOKEN: \${ADMIN_TOKEN}
      ROCKET_TLS: '{certs="/tls/tls.crt",key="/tls/tls.key"}'
      LOG_FILE: /data/vaultwarden.log
    ports: ["8447:80"]
    volumes: [./data:/data, ./tls:/tls:ro]
    security_opt: [no-new-privileges:true]
YAML
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http "https://127.0.0.1:8447/alive" 300 -k || die "Vaultwarden did not answer"
  publish_fact vaultwarden_url "https://$(my_ip):8447/ (the /admin page uses secrets/vaultwarden/admin_token)"
}
role_health() { hc_http "Vaultwarden answers" https://127.0.0.1:8447/alive -k; }
