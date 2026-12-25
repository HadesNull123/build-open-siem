#!/usr/bin/env bash
# GLPI (GPLv3): IT asset management, receives inventory from GLPI Agent. UI on port 8090.
# --refresh writes the compose file again with GLPI_IMAGE: the official image updates the database itself on start
# (GLPI 11 to 12 measured in tests/module-upgrade-test.sh).
# shellcheck disable=SC2034
STEPS=(docker files start)
REFRESH_STEPS=(files start)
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
  compose_service glpi "$D"
  wait_http http://127.0.0.1:8090/ 900 || die "GLPI did not answer after 15 minutes"
  glpi_db_current || die "GLPI did not finish updating its database to ${GLPI_IMAGE##*:} (docker logs of the glpi container)"
  publish_fact glpi_url "http://$(my_ip):8090/ (default account glpi/glpi: change it at the first login)"
  kv_put glpi/url "http://$(my_ip):8090"
}
# The database schema matches the running GLPI (the image updates it on start; this waits up to 15 minutes)
glpi_db_current() {
  local end=$((SECONDS + 900))
  while ((SECONDS < end)); do
    (cd "$D" && docker compose exec -T -u www-data glpi php /var/www/glpi/bin/console db:is_up_to_date) >/dev/null 2>&1 && return 0
    (cd "$D" && docker compose exec -T -u www-data glpi php /var/www/glpi/bin/console db:update --no-interaction) >/dev/null 2>&1 || true
    sleep 15
  done
  return 1
}
role_health() {
  hc "every GLPI container is running" compose_running "$D"
  hc "GLPI database is up to date for GLPI ${GLPI_IMAGE##*:}" bash -c "cd $D && docker compose exec -T -u www-data glpi php /var/www/glpi/bin/console db:is_up_to_date"
  hc_http "GLPI UI answers" http://127.0.0.1:8090/
}
