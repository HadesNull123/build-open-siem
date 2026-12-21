#!/usr/bin/env bash
# DefectDojo (BSD-3): quản lý lỗ hổng tập trung, nhập kết quả Trivy, Semgrep, ZAP, Nuclei, Prowler.
# HTTP 8080, HTTPS 8446.
# shellcheck disable=SC2034
STEPS=(docker fetch env start)
D=/opt/siem/defectdojo
s_docker() { install_docker; }
s_fetch() {
  local tag="$DEFECTDOJO_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$DEFECTDOJO_REPO" "$DEFECTDOJO_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Không tìm được tag DefectDojo"
  git_checkout "$DEFECTDOJO_REPO" "$D" "$tag"
  publish_fact defectdojo_tag "$tag"
}
s_env() {
  local env="$D/.env"; (umask 077; touch "$env")
  env_secret "$env" DD_ADMIN_PASSWORD defectdojo/admin_password 24
  env_set "$env" DD_PORT 8080
  env_set "$env" DD_TLS_PORT 8446
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http http://127.0.0.1:8080/login 1800 || die "DefectDojo chưa trả lời sau 30 phút"
  publish_fact defectdojo_url "http://$(my_ip):8080/ (user admin, secrets/defectdojo/admin_password)"
}
role_health() {
  hc_http "trang đăng nhập DefectDojo trả lời" http://127.0.0.1:8080/login
}
