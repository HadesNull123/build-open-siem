#!/usr/bin/env bash
# CISO Assistant Community (AGPL-3.0): quản lý rủi ro, tuân thủ (ISO 27001, NIST CSF...). HTTPS cổng 8443.
# shellcheck disable=SC2034
STEPS=(docker fetch start superuser)
D=/opt/siem/ciso-assistant
s_docker() { install_docker; }
s_fetch() {
  local tag="$CISO_ASSISTANT_TAG"
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$CISO_ASSISTANT_REPO" "$CISO_ASSISTANT_TAG_PATTERN")"
  [[ -n "$tag" ]] || die "Không tìm được tag CISO Assistant"
  git_checkout "$CISO_ASSISTANT_REPO" "$D" "$tag"
  publish_fact ciso_assistant_tag "$tag"
}
s_start() {
  (cd "$D" && CISO_ASSISTANT_URL="https://$(my_ip):8443" docker compose pull -q \
     && CISO_ASSISTANT_URL="https://$(my_ip):8443" docker compose up -d)
  wait_http https://127.0.0.1:8443/ 900 -k || die "CISO Assistant chưa trả lời sau 15 phút"
}
s_superuser() {
  local pw; pw="$(need_secret ciso-assistant/admin_password 24)"
  (cd "$D" && docker compose exec -T -e DJANGO_SUPERUSER_EMAIL="admin@siem.local" -e DJANGO_SUPERUSER_PASSWORD="$pw" \
     backend poetry run python manage.py createsuperuser --noinput) || echo "Superuser có thể đã tồn tại"
  publish_fact ciso_assistant_url "https://$(my_ip):8443/ (admin@siem.local, secrets/ciso-assistant/admin_password)"
}
role_health() {
  hc "mọi container CISO Assistant đang chạy" compose_running "$D"
  hc_http "giao diện CISO Assistant trả lời" https://127.0.0.1:8443/ -k
}
