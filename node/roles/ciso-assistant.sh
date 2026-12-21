#!/usr/bin/env bash
# CISO Assistant Community (AGPL-3.0): risk management and compliance (ISO 27001, NIST CSF...). HTTPS on port 8443.
# shellcheck disable=SC2034
STEPS=(docker fetch start superuser)
D=/opt/siem/ciso-assistant
s_docker() { install_docker; }
s_fetch() {
  local tag="$CISO_ASSISTANT_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$CISO_ASSISTANT_REPO" "$CISO_ASSISTANT_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Could not find a CISO Assistant tag"
  git_checkout "$CISO_ASSISTANT_REPO" "$D" "$tag"
  publish_fact ciso_assistant_tag "$tag"
}
s_start() {
  (cd "$D" && CISO_ASSISTANT_URL="https://$(my_ip):8443" docker compose pull -q \
     && CISO_ASSISTANT_URL="https://$(my_ip):8443" docker compose up -d)
  wait_http https://127.0.0.1:8443/ 900 -k || die "CISO Assistant did not answer after 15 minutes"
}
s_superuser() {
  local pw; pw="$(need_secret ciso-assistant/admin_password 24)"
  (cd "$D" && docker compose exec -T -e DJANGO_SUPERUSER_EMAIL="admin@siem.local" -e DJANGO_SUPERUSER_PASSWORD="$pw" \
     backend poetry run python manage.py createsuperuser --noinput) || echo "The superuser may already exist"
  publish_fact ciso_assistant_url "https://$(my_ip):8443/ (admin@siem.local, secrets/ciso-assistant/admin_password)"
}
role_health() {
  hc "every CISO Assistant container is running" compose_running "$D"
  hc_http "CISO Assistant UI answers" https://127.0.0.1:8443/ -k
}
