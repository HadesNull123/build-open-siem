#!/usr/bin/env bash
# Shuffle (SOAR) bằng docker compose của dự án. Tài khoản admin tạo ở lần đăng nhập đầu tiên: làm ngay sau khi cài.
# shellcheck disable=SC2034
STEPS=(docker fetch prepare start)
D=/opt/siem/shuffle

s_docker() { install_docker; }
s_fetch() {
  local tag="$SHUFFLE_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$SHUFFLE_REPO" "$SHUFFLE_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Không tìm được tag Shuffle"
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
  wait_http https://127.0.0.1:3443/ 900 -k || die "Shuffle chưa trả lời sau 15 phút"
  publish_fact shuffle_url "https://$(my_ip):3443/ (tạo tài khoản admin ở lần đăng nhập đầu)"
}
role_health() {
  hc "mọi container Shuffle đang chạy" compose_running "$D"
  hc_http "giao diện Shuffle trả lời" https://127.0.0.1:3443/ -k
}
