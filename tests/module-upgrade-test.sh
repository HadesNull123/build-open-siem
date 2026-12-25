#!/usr/bin/env bash
# Module upgrades with the official images (Docker Hub), using the role scripts' own compose files:
#   1. GLPI: a stack installed with the previous image (11.0.14) and one asset in its database; --refresh writes the
#      compose file with GLPI_IMAGE (12.x); the image updates the database itself and the asset is still there.
#   2. Dependency-Track: a new install is version 5 on PostgreSQL and its API answers; a stack installed with 4.x
#      (embedded H2) is kept on the 4.x images by --refresh, with a warning.
#   3. Oxidized: the stack installed with 0.38.1 moves to OXIDIZED_IMAGE with the role's config file; the REST API
#      answers and the device list is kept.
# Only dummy values are used, nothing is installed on the host. Requires Docker. Usage: tests/module-upgrade-test.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d /tmp/bos-modup.XXXXXX)"
PASS=0; FAIL=0
pass() { printf '  PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
check() { local n="$1"; shift; if "$@" >/dev/null 2>&1; then pass "$n"; else fail "$n"; fi; }
WARNS="$WORK/warnings"
# ---- the functions the role scripts call, as stubs (no host change)
die() { echo "DIE: $*" >&2; return 1; }
warn() { echo "WARN: $*" >&2; }
note() { :; }
report() { echo "$*" >>"$WARNS"; }
my_ip() { echo 127.0.0.1; }
install_docker() { :; }
publish_fact() { :; }
kv_put() { :; }
agent_dropin() { cat >/dev/null; }
env_set() { local f="$1" k="$2" v="$3"; grep -q "^$k=" "$f" 2>/dev/null || printf '%s=%s\n' "$k" "$v" >>"$f"; }
env_secret() { env_set "$1" "$2" "dummy-$(echo "$3" | tr '/' '-')"; }
wait_port() { local end=$((SECONDS + $2)); while ((SECONDS < end)); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 3; done; return 1; }
wait_http() { local end=$((SECONDS + $2)); while ((SECONDS < end)); do curl -fs -o /dev/null "$1" && return 0; sleep 5; done; return 1; }
compose_service() { (cd "$2" && docker compose up -d --remove-orphans) >/dev/null 2>&1; }
down() { (cd "$2" && docker compose down -v) >/dev/null 2>&1; }
# shellcheck source=../node/versions.env
source "$ROOT/node/versions.env"
NEW_GLPI="$GLPI_IMAGE" NEW_OX="$OXIDIZED_IMAGE"
cleanup() { for m in glpi dependency-track oxidized; do [[ -d "$WORK/$m" ]] && down "$m" "$WORK/$m"; done; rm -rf "$WORK"; }
trap cleanup EXIT
role() { # role FILE: load one role script in a subshell-friendly way, with its directory under $WORK
  # shellcheck source=/dev/null
  source "$ROOT/node/roles/$1.sh"; D="$WORK/$1"
}

echo "== GLPI: ${GLPI_PREV:=docker.io/glpi/glpi:11.0.14} -> ${NEW_GLPI##*:}"
(
  role glpi; GLPI_IMAGE="$GLPI_PREV"
  s_files && compose_service glpi "$D" && wait_http http://127.0.0.1:8090/ 900 && glpi_db_current
) && pass "GLPI ${GLPI_PREV##*:} installed, database up to date" || fail "GLPI ${GLPI_PREV##*:} install"
db_sql() { (cd "$WORK/glpi" && docker compose exec -T db mariadb -uglpi -pdummy-glpi-db_password glpi -N -e "$1"); }
db_sql "INSERT INTO glpi_computers (name, date_creation, date_mod) VALUES ('bos-upgrade-marker', NOW(), NOW())" >/dev/null 2>&1 \
  && pass "an asset written into the GLPI 11 database" || fail "write an asset"
(
  role glpi; GLPI_IMAGE="$NEW_GLPI"
  s_files && compose_service glpi "$D" && wait_http http://127.0.0.1:8090/ 900 && glpi_db_current
) && pass "--refresh moved GLPI to ${NEW_GLPI##*:} and the database is up to date" || fail "GLPI upgrade"
v="$( (cd "$WORK/glpi" && docker compose exec -T -u www-data glpi php /var/www/glpi/bin/console --version) 2>/dev/null)"
[[ "$v" == *"${NEW_GLPI##*:}"* ]] && pass "GLPI reports version ${NEW_GLPI##*:}" || fail "GLPI version after upgrade ($v)"
[[ "$(db_sql "SELECT COUNT(*) FROM glpi_computers WHERE name='bos-upgrade-marker'" 2>/dev/null)" == 1 ]] \
  && pass "the asset is still in the database after the upgrade" || fail "asset lost"
check "GLPI answers on 8090 after the upgrade" curl -fsS -o /dev/null http://127.0.0.1:8090/
down glpi "$WORK/glpi"

echo "== Dependency-Track: new install on ${DTRACK_API_IMAGE##*:} with PostgreSQL"
(
  role dependency-track; s_files && compose_service dependency-track "$D" && wait_http http://127.0.0.1:8081/api/version 900
) && pass "Dependency-Track ${DTRACK_API_IMAGE##*:} API answers" || fail "Dependency-Track 5 start"
v="$(curl -fsS http://127.0.0.1:8081/api/version 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin).get("version",""))' 2>/dev/null)"
[[ "$v" == "${DTRACK_API_IMAGE##*:}" ]] && pass "API reports version $v" || fail "API version ($v)"
check "the API stores its data in PostgreSQL" bash -c "cd $WORK/dependency-track && docker compose exec -T postgres psql -U dtrack -d dtrack -tAc \"SELECT count(*) FROM information_schema.tables WHERE table_schema='public'\" | awk '\$1>20{f=1} END{exit !f}'"
check "frontend answers on 8082" curl -fsS -o /dev/null http://127.0.0.1:8082/
check "no password in the compose file (it reads .env)" bash -c "! grep -q 'dummy-' $WORK/dependency-track/docker-compose.yml"
check ".env is readable by root only" bash -c "[[ \$(stat -c %a $WORK/dependency-track/.env) == 600 ]]"
down dependency-track "$WORK/dependency-track"; rm -rf "$WORK/dependency-track"
mkdir -p "$WORK/dependency-track"
printf 'services:\n  apiserver:\n    image: %s\n' "$DTRACK4_API_IMAGE" >"$WORK/dependency-track/docker-compose.yml"
: >"$WARNS"
( role dependency-track; s_files ) >/dev/null 2>&1
grep -q "image: $DTRACK4_API_IMAGE" "$WORK/dependency-track/docker-compose.yml" && ! grep -q postgres "$WORK/dependency-track/docker-compose.yml" \
  && pass "--refresh keeps a 4.x (H2) machine on ${DTRACK4_API_IMAGE##*:}" || fail "4.x machine was changed"
grep -q "cannot import H2" "$WARNS" && pass "and warns why" || fail "no warning for the 4.x machine"
rm -rf "$WORK/dependency-track"

echo "== Oxidized: ${OX_PREV:=docker.io/oxidized/oxidized:0.38.1} -> ${NEW_OX##*:}"
(
  role oxidized; OXIDIZED_IMAGE="$OX_PREV"
  s_files && echo "sw1:ios:192.0.2.1:user:pw" >"$D/config/router.db" && chown 30000:30000 "$D/config/router.db" \
    && compose_service oxidized "$D" && wait_http http://127.0.0.1:8899/nodes.json 300
) && pass "Oxidized ${OX_PREV##*:} REST API answers" || fail "Oxidized ${OX_PREV##*:} start"
(
  role oxidized; OXIDIZED_IMAGE="$NEW_OX"; s_files && compose_service oxidized "$D" && sleep 10 && wait_http http://127.0.0.1:8899/nodes.json 300
) && pass "--refresh moved Oxidized to ${NEW_OX##*:} and the REST API answers" || fail "Oxidized upgrade"
check "the running container is ${NEW_OX##*:}" bash -c "docker inspect oxidized-oxidized-1 --format '{{.Config.Image}}' | grep -q '${NEW_OX##*:}'"
check "the device list is kept (sw1 is listed)" bash -c "curl -fsS http://127.0.0.1:8899/nodes.json | grep -q sw1"
check "the config file was not replaced" grep -q 'rest: 0.0.0.0:8888' "$WORK/oxidized/config/config"

echo "PASSED $PASS, FAILED $FAIL"
((FAIL == 0))
