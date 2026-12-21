#!/usr/bin/env bash
# OWASP Dependency-Track (Apache 2.0) theo dõi lỗ hổng theo SBOM, kèm Syft (Apache 2.0) để sinh SBOM.
# API cổng 8081, giao diện 8082. Đăng nhập đầu tiên admin/admin và bắt buộc đổi mật khẩu.
# shellcheck disable=SC2034
STEPS=(docker files start syft)
D=/opt/siem/dependency-track
s_docker() { install_docker; }
s_files() {
  mkdir -p "$D"
  cat >"$D/docker-compose.yml" <<YAML
services:
  apiserver:
    image: $DTRACK_API_IMAGE
    restart: unless-stopped
    deploy: {resources: {limits: {memory: 6g}}}
    ports: ["8081:8080"]
    volumes: [data:/data]
  frontend:
    image: $DTRACK_FRONTEND_IMAGE
    restart: unless-stopped
    environment: {API_BASE_URL: "http://$(my_ip):8081"}
    ports: ["8082:8080"]
volumes: {data: {}}
YAML
}
s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http http://127.0.0.1:8081/api/version 900 || die "Dependency-Track API chưa trả lời"
  publish_fact dependency_track_url "http://$(my_ip):8082/ (lần đầu admin/admin, đổi ngay)"
}
s_syft() {
  docker pull -q "$SYFT_IMAGE"
  cat >/usr/local/bin/syft <<SH
#!/bin/sh
# Syft chạy bằng container: syft <image hoặc thư mục> -o cyclonedx-json
exec docker run --rm -v "\$PWD:/src" -w /src -v /var/run/docker.sock:/var/run/docker.sock:ro $SYFT_IMAGE "\$@"
SH
  chmod 755 /usr/local/bin/syft
}
role_health() {
  hc "mọi container Dependency-Track đang chạy" compose_running "$D"
  hc_http "API Dependency-Track trả lời" http://127.0.0.1:8081/api/version
  hc "Syft chạy được" syft version
}
