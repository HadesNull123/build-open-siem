#!/usr/bin/env bash
# Harbor (CNCF, Apache 2.0): internal image registry, Trivy vulnerability scanning, image signing. HTTPS on port 8445.
# --refresh moves an installed Harbor to HARBOR_VERSION the way Harbor's upgrade guide describes: stop it, keep a
# copy of the old installer directory and of the database files, unpack the new release, write harbor.yml again
# from the new template (the database migrates itself when the new core starts), then run install.sh.
# shellcheck disable=SC2034
STEPS=(docker download config install)
REFRESH_STEPS=(download config install)
D=/opt/siem/harbor

s_docker() { install_docker; }

# Version of the unpacked release, from the image archive name (harbor.v2.15.5.tar.gz)
harbor_unpacked() {
  local f; f="$(compgen -G "$D/harbor.v*.tar.gz" | head -1)" || return 1
  f="${f##*/harbor.v}"; echo "${f%.tar.gz}"
}
harbor_url() { # the release asset; the name gained an -amd64 suffix in 2.16
  local alt
  url_exists "$HARBOR_URL" && { echo "$HARBOR_URL"; return 0; }
  if [[ "$HARBOR_URL" == *-amd64.tgz ]]; then alt="${HARBOR_URL%-amd64.tgz}.tgz"; else alt="${HARBOR_URL%.tgz}-amd64.tgz"; fi
  url_exists "$alt" && { echo "$alt"; return 0; }
  return 1
}
s_download() {
  local cur url; cur="$(harbor_unpacked || true)"
  [[ -x "$D/install.sh" && "$cur" == "$HARBOR_VERSION" ]] && return 0
  url="$(harbor_url)" || die "$HARBOR_URL not found, fix HARBOR_VERSION"
  download "$url" /tmp/harbor.tgz
  if [[ -x "$D/install.sh" ]]; then
    local bak; bak="/opt/siem/harbor.bak-${cur:-old}-$(date +%Y%m%d%H%M%S)"
    note "Upgrading Harbor ${cur:-?} to $HARBOR_VERSION (old installer kept in $bak)"
    (cd "$D" && docker compose down) || warn "Harbor did not stop cleanly"
    mv "$D" "$bak"
    if [[ -d /data/database ]]; then
      cp -a /data/database "$bak/database" || die "Could not copy /data/database before the upgrade"
    fi
  fi
  mkdir -p /opt/siem; tar xzf /tmp/harbor.tgz -C /opt/siem; rm -f /tmp/harbor.tgz
  [[ -f "$D/harbor.yml.tmpl" ]] || die "The Harbor archive has no harbor.yml.tmpl"
}
s_config() {
  ensure_node_cert
  install -d -m 700 "$D/certs"
  install -m 644 "$SIEM_TLS/node-chain.crt" "$D/certs/tls.crt"
  install -m 600 "$SIEM_TLS/node.key" "$D/certs/tls.key"
  local admin db
  admin="$(need_secret harbor/admin_password 24)"; db="$(need_secret harbor/db_password 32 alnum)"
  python3 - "$D" "$(my_ip)" "$admin" "$db" <<'PY'
import re, sys
d, ip, admin, db = sys.argv[1:]
s = open(f"{d}/harbor.yml.tmpl").read()
s = re.sub(r"^hostname: .*$", f"hostname: {ip}", s, count=1, flags=re.M)
s = re.sub(r"(^http:\s*\n(?:\s*#.*\n)*\s*port: )\d+", r"\g<1>8880", s, count=1, flags=re.M)
s = re.sub(r"(^https:\s*\n(?:\s*#.*\n)*\s*port: )\d+", r"\g<1>8445", s, count=1, flags=re.M)
s = re.sub(r"^(\s*certificate: ).*$", rf"\g<1>{d}/certs/tls.crt", s, count=1, flags=re.M)
s = re.sub(r"^(\s*private_key: ).*$", rf"\g<1>{d}/certs/tls.key", s, count=1, flags=re.M)
s = re.sub(r"^harbor_admin_password: .*$", f"harbor_admin_password: {admin}", s, count=1, flags=re.M)
s = re.sub(r"(^database:\s*\n(?:\s*#.*\n)*\s*password: ).*$", rf"\g<1>{db}", s, count=1, flags=re.M)
for need in ("hostname: " + ip, "port: 8880", "port: 8445", "certs/tls.crt", "certs/tls.key"):
    if need not in s:
        sys.exit(f"harbor.yml.tmpl changed: could not set '{need}'")
open(f"{d}/harbor.yml", "w").write(s)
PY
  chmod 600 "$D/harbor.yml"
}
s_install() {
  (cd "$D" && ./install.sh --with-trivy)
  wait_http "https://127.0.0.1:8445/api/v2.0/health" 600 -k || die "Harbor is not healthy"
  publish_fact harbor_url "https://$(my_ip):8445/ (Harbor $HARBOR_VERSION, user admin, secrets/harbor/admin_password)"
}
role_health() {
  hc "Harbor reports every component healthy" bash -c "curl -fsS -k https://127.0.0.1:8445/api/v2.0/health | python3 -c 'import json,sys;sys.exit(0 if json.load(sys.stdin)[\"status\"]==\"healthy\" else 1)'"
  hc "Harbor runs the pinned release $HARBOR_VERSION" test "$(harbor_unpacked)" == "$HARBOR_VERSION"
}
