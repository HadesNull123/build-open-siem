#!/usr/bin/env bash
# DefectDojo (BSD-3): central vulnerability management, imports results from Trivy, Semgrep, ZAP, Nuclei, Prowler.
# HTTP 8080, HTTPS 8446.
# shellcheck disable=SC2034
STEPS=(docker fetch env start)
D=/opt/siem/defectdojo
s_docker() { install_docker; }
s_fetch() {
  local tag="$DEFECTDOJO_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$DEFECTDOJO_REPO" "$DEFECTDOJO_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Could not find a DefectDojo tag"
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
  wait_http http://127.0.0.1:8080/login 1800 || die "DefectDojo did not answer after 30 minutes"
  publish_fact defectdojo_url "http://$(my_ip):8080/ (user admin, secrets/defectdojo/admin_password)"
}
role_health() {
  hc_http "DefectDojo login page answers" http://127.0.0.1:8080/login
}
