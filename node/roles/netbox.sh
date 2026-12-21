#!/usr/bin/env bash
# NetBox (Apache 2.0): nguồn sự thật về mạng, IP, thiết bị (bản docker chính thức netbox-docker). Cổng 8085.
# shellcheck disable=SC2034
STEPS=(docker fetch env start)
D=/opt/siem/netbox-docker
s_docker() { install_docker; }
s_fetch() {
  local tag="$NETBOX_DOCKER_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$NETBOX_DOCKER_REPO" "$NETBOX_DOCKER_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Không tìm được tag netbox-docker"
  git_checkout "$NETBOX_DOCKER_REPO" "$D" "$tag"
  publish_fact netbox_docker_tag "$tag"
}
s_env() {
  local env="$D/env/netbox.env"
  env_set "$env" SKIP_SUPERUSER false
  env_set "$env" SUPERUSER_NAME admin
  env_set "$env" SUPERUSER_EMAIL "admin@$(json_get "$SIEM_ETC/node.json" "d['cluster_name']").local"
  env_secret "$env" SUPERUSER_PASSWORD netbox/admin_password 24
  env_secret "$env" SECRET_KEY netbox/secret_key 60
  chmod 600 "$D"/env/*.env
  printf 'services:\n  netbox:\n    ports:\n      - "8085:8080"\n' >"$D/docker-compose.override.yml"
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http http://127.0.0.1:8085/login/ 1200 || die "NetBox chưa trả lời sau 20 phút"
  publish_fact netbox_url "http://$(my_ip):8085/ (user admin, secrets/netbox/admin_password)"
}
role_health() {
  hc "mọi container NetBox đang chạy" compose_running "$D"
  hc_http "trang đăng nhập NetBox trả lời" http://127.0.0.1:8085/login/
}
