#!/usr/bin/env bash
# Greenbone Community Edition (OpenVAS) with the official compose file. The UI only listens on 127.0.0.1:9392:
# reach it through an SSH tunnel or a reverse proxy behind Keycloak. The first feed sync takes several hours.
# shellcheck disable=SC2034
STEPS=(docker fetch start password)
D=/opt/siem/greenbone
P=greenbone-community-edition
gc() { (cd "$D" && docker compose -f compose.yaml -p "$P" "$@"); }

s_docker() { install_docker; }
s_fetch() { mkdir -p "$D"; download "$GREENBONE_COMPOSE_URL" "$D/compose.yaml"; }
s_start() { compose_service greenbone "$D" "$P"; }
s_password() {
  local i
  for i in $(seq 1 60); do gc exec -T -u gvmd gvmd gvmd --get-users >/dev/null 2>&1 && break; sleep 10; done
  local pw; pw="$(need_secret greenbone/admin_password 24)"
  gc exec -T -u gvmd gvmd gvmd --user=admin --new-password="$pw"
  publish_fact greenbone_url "http://127.0.0.1:9392 on $(my_ip) (SSH tunnel; user admin, secrets/greenbone/admin_password)"
}
role_health() {
  local s
  for s in gvmd gsa ospd-openvas redis-server pg-gvm; do
    hc "container $s is running" bash -c "cd $D && docker compose -f compose.yaml -p $P ps --status running --services | grep -qx $s"
  done
  hc_http "GSA UI answers" http://127.0.0.1:9392/
}
