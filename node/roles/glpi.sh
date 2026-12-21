#!/usr/bin/env bash
# GLPI (GPLv3): quản lý tài sản CNTT, nhận inventory từ GLPI Agent. Giao diện cổng 8090.
# shellcheck disable=SC2034
STEPS=(docker files start)
D=/opt/siem/glpi
s_docker() { install_docker; }
s_files() {
  mkdir -p "$D"
  local env="$D/.env"; (umask 077; touch "$env")
  env_secret "$env" DB_PASSWORD glpi/db_password 32
  env_secret "$env" DB_ROOT_PASSWORD glpi/db_root_password 32
  cat >"$D/docker-compose.yml" <<YAML
services:
  db:
    image: $MARIADB_IMAGE
    restart: unless-stopped
    environment:
      MARIADB_DATABASE: glpi
      MARIADB_USER: glpi
      MARIADB_PASSWORD: \${DB_PASSWORD}
      MARIADB_ROOT_PASSWORD: \${DB_ROOT_PASSWORD}
    volumes: [db:/var/lib/mysql]
  glpi:
    image: $GLPI_IMAGE
    restart: unless-stopped
    depends_on: [db]
    environment:
      GLPI_DB_HOST: db
      GLPI_DB_PORT: "3306"
      GLPI_DB_NAME: glpi
      GLPI_DB_USER: glpi
      GLPI_DB_PASSWORD: \${DB_PASSWORD}
    ports: ["8090:80"]
    volumes: [glpi:/var/glpi]
volumes: {db: {}, glpi: {}}
YAML
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http http://127.0.0.1:8090/ 900 || die "GLPI chưa trả lời sau 15 phút"
  publish_fact glpi_url "http://$(my_ip):8090/ (tài khoản mặc định glpi/glpi: đổi ngay lần đầu đăng nhập)"
  kv_put glpi/url "http://$(my_ip):8090"
}
role_health() {
  hc "mọi container GLPI đang chạy" compose_running "$D"
  hc_http "giao diện GLPI trả lời" http://127.0.0.1:8090/
}
