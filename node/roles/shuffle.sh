#!/usr/bin/env bash
# Shuffle (SOAR) with the project's docker compose. The admin account is created at the first login: do it right after the install.
# shellcheck disable=SC2034
STEPS=(docker fetch prepare start)
D=/opt/siem/shuffle

s_docker() { install_docker; }
s_fetch() {
  local tag="$SHUFFLE_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$SHUFFLE_REPO" "$SHUFFLE_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Could not find a Shuffle tag"
  git_checkout "$SHUFFLE_REPO" "$D" "$tag"
  publish_fact shuffle_tag "$tag"
}
s_prepare() {
  mkdir -p "$D/shuffle-database"; chown -R 1000:1000 "$D/shuffle-database"
  set_sysctl vm.max_map_count 262144
  local env="$D/.env" pw
  pw="$(secret_get shuffle/opensearch_password 24)"
  env_set_if "$env" SHUFFLE_OPENSEARCH_PASSWORD "$pw"
  env_set_if "$env" OPENSEARCH_INITIAL_ADMIN_PASSWORD "$pw"
  chmod 600 "$env"
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http https://127.0.0.1:3443/ 900 -k || die "Shuffle did not answer after 15 minutes"
  publish_fact shuffle_url "https://$(my_ip):3443/ (create the admin account at the first login)"
}
role_health() {
  hc "every Shuffle container is running" compose_running "$D"
  hc_http "Shuffle UI answers" https://127.0.0.1:3443/ -k
}
