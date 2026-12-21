#!/usr/bin/env bash
# OWASP Dependency-Track (Apache 2.0) tracks vulnerabilities from SBOMs, with Syft (Apache 2.0) to generate SBOMs.
# API on port 8081, UI on 8082. First login is admin/admin and forces a password change.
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
  wait_http http://127.0.0.1:8081/api/version 900 || die "Dependency-Track API did not answer"
  publish_fact dependency_track_url "http://$(my_ip):8082/ (first login admin/admin, change it now)"
}
s_syft() {
  docker pull -q "$SYFT_IMAGE"
  cat >/usr/local/bin/syft <<SH
#!/bin/sh
# Syft runs in a container: syft <image or directory> -o cyclonedx-json
exec docker run --rm -v "\$PWD:/src" -w /src -v /var/run/docker.sock:/var/run/docker.sock:ro $SYFT_IMAGE "\$@"
SH
  chmod 755 /usr/local/bin/syft
}
role_health() {
  hc "every Dependency-Track container is running" compose_running "$D"
  hc_http "Dependency-Track API answers" http://127.0.0.1:8081/api/version
  hc "Syft runs" syft version
}
