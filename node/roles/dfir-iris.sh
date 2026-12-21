#!/usr/bin/env bash
# DFIR-IRIS (quản lý sự cố) bằng docker compose của dự án iris-web.
# shellcheck disable=SC2034
STEPS=(docker fetch env start)
D=/opt/siem/iris-web

s_docker() { install_docker; }
s_fetch() {
  local tag="$IRIS_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$IRIS_REPO" "$IRIS_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Không tìm được tag iris-web"
  git_checkout "$IRIS_REPO" "$D" "$tag"
  publish_fact iris_tag "$tag"
}
s_env() {
  local env="$D/.env"
  [[ -f "$env" ]] || cp "$D/.env.model" "$env"
  chmod 600 "$env"
  env_secret "$env" POSTGRES_PASSWORD dfir-iris/postgres_password 32
  env_secret "$env" POSTGRES_ADMIN_PASSWORD dfir-iris/postgres_admin_password 32
  env_secret "$env" IRIS_SECRET_KEY dfir-iris/secret_key 48
  env_secret "$env" IRIS_SECURITY_PASSWORD_SALT dfir-iris/password_salt 32
  env_secret "$env" IRIS_ADM_PASSWORD dfir-iris/admin_password 24
  # Khoá API của admin, để Wazuh tạo alert trong IRIS
  local key; key="$(need_secret dfir-iris/api_key 48 alnum)"
  env_set "$env" IRIS_ADM_API_KEY "$key"
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http https://127.0.0.1/login 900 -k || die "IRIS chưa trả lời sau 15 phút"
  publish_fact iris_url "https://$(my_ip)/ (user administrator, secrets/dfir-iris/admin_password)"
  kv_put integration/iris_url "https://$(my_ip)"
}
iris_api_ok() {
  local key; key="$(need_secret dfir-iris/api_key)"
  curl -fsS -k -H "Authorization: Bearer $key" https://127.0.0.1/api/ping | grep -q success
}
role_health() {
  hc "mọi container IRIS đang chạy" compose_running "$D"
  hc "API IRIS nhận khoá do bộ cài đặt" iris_api_ok
  hc_http "trang đăng nhập IRIS trả lời" https://127.0.0.1/login -k
}
