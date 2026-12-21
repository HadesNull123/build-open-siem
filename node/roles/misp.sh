#!/usr/bin/env bash
# MISP (threat intel) with the official misp-docker project.
# shellcheck disable=SC2034
STEPS=(docker fetch env start seed_ioc)
D=/opt/siem/misp-docker

s_docker() { install_docker; }
s_fetch() {
  local tag="$MISP_DOCKER_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$MISP_DOCKER_REPO" "$MISP_DOCKER_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Could not find a misp-docker tag"
  git_checkout "$MISP_DOCKER_REPO" "$D" "$tag"
  publish_fact misp_docker_tag "$tag"
}
s_env() {
  local env="$D/.env"
  [[ -f "$env" ]] || cp "$D/template.env" "$env"
  chmod 600 "$env"
  env_set "$env" BASE_URL "https://$(my_ip)"
  env_set "$env" ADMIN_EMAIL "admin@$(json_get "$SIEM_ETC/node.json" "d['cluster_name']").local"
  env_secret "$env" ADMIN_PASSWORD misp/admin_password 24
  env_set "$env" ADMIN_ORG "SOC"
  local key; key="$(need_secret misp/api_key 40 alnum)"
  env_set "$env" ADMIN_KEY "$key"
  env_secret_if "$env" MYSQL_PASSWORD misp/mysql_password 32
  env_secret_if "$env" MYSQL_ROOT_PASSWORD misp/mysql_root_password 32
  env_secret_if "$env" REDIS_PASSWORD misp/redis_password 32
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http https://127.0.0.1/users/login 1200 -k || die "MISP did not answer after 20 minutes"
  publish_fact misp_url "https://$(my_ip)/ (admin@...local, secrets/misp/admin_password)"
  kv_put integration/misp_url "https://$(my_ip)"
}
misp_api() { # misp_api METHOD PATH [JSON]
  local key; key="$(need_secret misp/api_key)"
  curl -fsS -k -X "$1" -H "Authorization: $key" -H 'Accept: application/json' -H 'Content-Type: application/json' \
    ${3:+-d "$3"} "https://127.0.0.1$2"
}
s_seed_ioc() {
  # Test event with an IOC from the documentation range (TEST-NET-2), used to check the MISP -> Wazuh flow
  if misp_api POST /attributes/restSearch '{"returnFormat":"json","value":"198.51.100.77"}' | grep -q 198.51.100.77; then
    echo "Test IOC already present"; return 0
  fi
  misp_api POST /events/add '{"Event":{"info":"SIEM installer end-to-end test IOC (safe, TEST-NET-2)","distribution":0,"threat_level_id":4,"analysis":2,"published":true,"Attribute":[{"type":"ip-dst","category":"Network activity","value":"198.51.100.77","to_ids":true,"comment":"siem-installer e2e"}]}}' >/dev/null
}
misp_version_ok() { misp_api GET /servers/getVersion | grep -q version; }

role_health() {
  hc "every MISP container is running" compose_running "$D"
  hc_http "MISP login page answers" https://127.0.0.1/users/login -k
  hc "MISP API accepts the key set by the installer" misp_version_ok
}
