#!/usr/bin/env bash
# Oxidized (Apache 2.0): sao lưu cấu hình thiết bị mạng (switch, router, firewall) định kỳ, theo dõi thay đổi.
# Danh sách thiết bị: /opt/siem/oxidized/config/router.db (tên:kiểu:IP:user:mật khẩu). Giao diện/API cổng 8899.
# shellcheck disable=SC2034
STEPS=(docker files start)
D=/opt/siem/oxidized
s_docker() { install_docker; }
s_files() {
  mkdir -p "$D/config"
  [[ -f "$D/config/router.db" ]] || : >"$D/config/router.db"
  [[ -f "$D/config/config" ]] || cat >"$D/config/config" <<'YAML'
---
interval: 3600
log: /home/oxidized/.config/oxidized/oxidized.log
rest: 0.0.0.0:8888
input: {default: ssh, ssh: {secure: true}}
output: {default: git, git: {user: oxidized, email: oxidized@localhost, repo: /home/oxidized/.config/oxidized/configs.git}}
source:
  default: csv
  csv: {file: /home/oxidized/.config/oxidized/router.db, delimiter: !ruby/regexp /:/, map: {name: 0, model: 1, ip: 2, username: 3, password: 4}}
YAML
  chmod 600 "$D/config/router.db"; chown -R 30000:30000 "$D/config"
  cat >"$D/docker-compose.yml" <<YAML
services:
  oxidized:
    image: $OXIDIZED_IMAGE
    restart: unless-stopped
    environment: {CONFIG_RELOAD_INTERVAL: "600"}
    ports: ["8899:8888"]
    volumes: [./config:/home/oxidized/.config/oxidized]
YAML
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_port 8899 300 || die "Oxidized chưa mở cổng"
  publish_fact oxidized "http://$(my_ip):8899/nodes (thêm thiết bị vào router.db)"
  agent_dropin oxidized <<'XML'
  <localfile>
    <log_format>syslog</log_format>
    <location>/opt/siem/oxidized/config/oxidized.log</location>
  </localfile>
XML
}
role_health() { hc "container Oxidized đang chạy" compose_running "$D"; hc_port 8899; }
