#!/usr/bin/env bash
# OWASP Dependency-Track (Apache 2.0) tracks vulnerabilities from SBOMs, with Syft (Apache 2.0) to generate SBOMs.
# API on port 8081, UI on 8082. First login is admin/admin and forces a password change.
# Dependency-Track 5 stores everything in PostgreSQL (a container of this stack). A machine installed with 4.x keeps
# its embedded H2 database on the 4.x images: v5 cannot import H2, so --refresh never moves it by itself (see
# "Dependency-Track 5" in docs/user-guide.md for the move).
# shellcheck disable=SC2034
STEPS=(docker files start syft)
REFRESH_STEPS=(files start)
D=/opt/siem/dependency-track

s_docker() { install_docker; }

# An existing 4.x stack: a compose file without the PostgreSQL service
dtrack_v4_installed() { [[ -f "$D/docker-compose.yml" ]] && ! grep -q '^  postgres:' "$D/docker-compose.yml"; }

s_files() {
  mkdir -p "$D"
  if dtrack_v4_installed; then
    report warn "Dependency-Track 4.x with its embedded H2 database stays on ${DTRACK4_API_IMAGE##*:}: version 5 needs PostgreSQL and cannot import H2 (docs/user-guide.md, Dependency-Track 5)"
    cat >"$D/docker-compose.yml" <<YAML
services:
  apiserver:
    image: $DTRACK4_API_IMAGE
    restart: unless-stopped
    deploy: {resources: {limits: {memory: 6g}}}
    ports: ["8081:8080"]
    volumes: [data:/data]
  frontend:
    image: $DTRACK4_FRONTEND_IMAGE
    restart: unless-stopped
    environment: {API_BASE_URL: "http://$(my_ip):8081"}
    ports: ["8082:8080"]
volumes: {data: {}}
YAML
    return 0
  fi
  local env="$D/.env"; (umask 077; touch "$env")
  env_secret "$env" DB_PASSWORD dependency-track/db_password 32
  cat >"$D/docker-compose.yml" <<YAML
services:
  postgres:
    image: $POSTGRES_IMAGE
    restart: unless-stopped
    environment:
      POSTGRES_DB: dtrack
      POSTGRES_USER: dtrack
      POSTGRES_PASSWORD: \${DB_PASSWORD}
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U dtrack -d dtrack"]
      interval: 5s
      timeout: 3s
      retries: 20
    volumes: [db:/var/lib/postgresql/data]
  apiserver:
    image: $DTRACK_API_IMAGE
    restart: unless-stopped
    depends_on: {postgres: {condition: service_healthy}}
    deploy: {resources: {limits: {memory: 4g}}}
    environment:
      TZ: Etc/UTC
      DT_DATASOURCE_URL: "jdbc:postgresql://postgres:5432/dtrack"
      DT_DATASOURCE_USERNAME: dtrack
      DT_DATASOURCE_PASSWORD: \${DB_PASSWORD}
    ports: ["8081:8080"]
    volumes: [data:/data]
  frontend:
    image: $DTRACK_FRONTEND_IMAGE
    restart: unless-stopped
    environment: {API_BASE_URL: "http://$(my_ip):8081"}
    ports: ["8082:8080"]
volumes: {data: {}, db: {}}
YAML
}
s_start() {
  compose_service dependency-track "$D"
  wait_http http://127.0.0.1:8081/api/version 900 || die "Dependency-Track API did not answer"
  publish_fact dependency_track_url "http://$(my_ip):8082/ (Dependency-Track $(dtrack_version), first login admin/admin, change it now)"
}
dtrack_version() {
  curl -fsS http://127.0.0.1:8081/api/version | python3 -c 'import json,sys;print(json.load(sys.stdin).get("version",""))'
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
