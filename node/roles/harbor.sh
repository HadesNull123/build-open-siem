#!/usr/bin/env bash
# Harbor (CNCF, Apache 2.0): internal image registry, Trivy vulnerability scanning, image signing. HTTPS on port 8445.
# shellcheck disable=SC2034
STEPS=(docker download config install)
D=/opt/siem/harbor
s_docker() { install_docker; }
s_download() {
  [[ -x "$D/install.sh" ]] && return 0
  url_exists "$HARBOR_URL" || die "$HARBOR_URL not found, fix HARBOR_VERSION"
  download "$HARBOR_URL" /tmp/harbor.tgz
  mkdir -p /opt/siem; tar xzf /tmp/harbor.tgz -C /opt/siem; rm -f /tmp/harbor.tgz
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
s = re.sub(r"(^http:\s*\n\s*port: )\d+", r"\g<1>8880", s, count=1, flags=re.M)
s = re.sub(r"(^https:\s*\n\s*port: )\d+", r"\g<1>8445", s, count=1, flags=re.M)
s = re.sub(r"^(\s*certificate: ).*$", rf"\g<1>{d}/certs/tls.crt", s, count=1, flags=re.M)
s = re.sub(r"^(\s*private_key: ).*$", rf"\g<1>{d}/certs/tls.key", s, count=1, flags=re.M)
s = re.sub(r"^harbor_admin_password: .*$", f"harbor_admin_password: {admin}", s, count=1, flags=re.M)
s = re.sub(r"(^database:\s*\n\s*password: ).*$", rf"\g<1>{db}", s, count=1, flags=re.M)
open(f"{d}/harbor.yml", "w").write(s)
PY
  chmod 600 "$D/harbor.yml"
}
s_install() {
  (cd "$D" && ./install.sh --with-trivy)
  wait_http "https://127.0.0.1:8445/api/v2.0/health" 600 -k || die "Harbor is not healthy"
  publish_fact harbor_url "https://$(my_ip):8445/ (user admin, secrets/harbor/admin_password)"
}
role_health() {
  hc "Harbor reports every component healthy" bash -c "curl -fsS -k https://127.0.0.1:8445/api/v2.0/health | python3 -c 'import json,sys;sys.exit(0 if json.load(sys.stdin)[\"status\"]==\"healthy\" else 1)'"
}
