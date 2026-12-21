#!/usr/bin/env bash
# Prometheus + Grafana giám sát chính hệ thống SIEM (CPU, RAM, đĩa của mọi node qua node_exporter).
# shellcheck disable=SC2034
STEPS=(packages prometheus grafana sso)

s_packages() {
  apt_install prometheus apt-transport-https
  if ! pkg_installed grafana; then
    install -d -m 0755 /etc/apt/keyrings
    curl -fsSL https://apt.grafana.com/gpg.key | gpg --dearmor --yes -o /etc/apt/keyrings/grafana.gpg
    echo "deb [signed-by=/etc/apt/keyrings/grafana.gpg] https://apt.grafana.com stable main" >/etc/apt/sources.list.d/grafana.list
    apt_update
    apt_install grafana
  fi
}

s_prometheus() {
  mkdir -p /etc/prometheus/targets
  cluster_json | python3 -c 'import json,sys
d=json.load(sys.stdin)
t=[{"targets":[n["ip"]+":9100"],"labels":{"hostname":n["hostname"],"roles":",".join(sorted(n["roles"]))}} for n in d["nodes"]]
json.dump(t, open("/etc/prometheus/targets/nodes.json","w"), indent=2)'
  cat >/etc/prometheus/prometheus.yml <<'YAML'
# Sinh bởi siem-installer
global:
  scrape_interval: 30s
  evaluation_interval: 30s
scrape_configs:
  - job_name: prometheus
    static_configs: [{targets: ["127.0.0.1:9090"]}]
  - job_name: siem-nodes
    file_sd_configs: [{files: ["/etc/prometheus/targets/*.json"]}]
YAML
  chown -R prometheus:prometheus /etc/prometheus/targets
  promtool check config /etc/prometheus/prometheus.yml
  svc_start prometheus
  wait_port 9090 60
}

s_grafana() {
  local pw; pw="$(need_secret monitoring/grafana_admin_password 24)"
  python3 - "$pw" <<'PY'
import re, sys
p = "/etc/grafana/grafana.ini"
s = open(p).read()
s = re.sub(r"^;?admin_password = .*$", "admin_password = " + sys.argv[1], s, count=1, flags=re.M)
s = re.sub(r"^;?disable_gravatar = .*$", "disable_gravatar = true", s, count=1, flags=re.M)
s = re.sub(r"^;?reporting_enabled = .*$", "reporting_enabled = false", s, count=1, flags=re.M)
open(p, "w").write(s)
PY
  chmod 640 /etc/grafana/grafana.ini; chown root:grafana /etc/grafana/grafana.ini
  mkdir -p /etc/grafana/provisioning/datasources
  cat >/etc/grafana/provisioning/datasources/siem.yaml <<'YAML'
apiVersion: 1
datasources:
  - name: Prometheus
    type: prometheus
    url: http://127.0.0.1:9090
    isDefault: true
YAML
  svc_start grafana-server
  wait_port 3000 120
  publish_fact grafana_url "http://$(my_ip):3000/ (user admin, secrets/monitoring/grafana_admin_password)"
}

s_sso() {
  if [[ "$(planned_count keycloak)" == 0 ]]; then echo "Cụm không có Keycloak"; return 0; fi
  local issuer sec
  issuer="$(kv_wait keycloak/realm_ready 21600)"
  sec="$(need_secret keycloak/grafana_client_secret 40 alnum)"
  ensure_node_cert
  install -m 644 "$SIEM_TLS/ca.crt" /etc/grafana/siem-ca.crt
  mkdir -p /etc/systemd/system/grafana-server.service.d
  (umask 077; cat >/etc/default/grafana-server.siem <<ENV
GF_AUTH_GENERIC_OAUTH_ENABLED=true
GF_AUTH_GENERIC_OAUTH_NAME=Keycloak
GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP=true
GF_AUTH_GENERIC_OAUTH_CLIENT_ID=grafana
GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET=$sec
GF_AUTH_GENERIC_OAUTH_SCOPES=openid email profile
GF_AUTH_GENERIC_OAUTH_AUTH_URL=$issuer/protocol/openid-connect/auth
GF_AUTH_GENERIC_OAUTH_TOKEN_URL=$issuer/protocol/openid-connect/token
GF_AUTH_GENERIC_OAUTH_API_URL=$issuer/protocol/openid-connect/userinfo
GF_AUTH_GENERIC_OAUTH_TLS_CLIENT_CA=/etc/grafana/siem-ca.crt
GF_SERVER_ROOT_URL=http://$(my_ip):3000/
ENV
  )
  chown root:grafana /etc/default/grafana-server.siem; chmod 640 /etc/default/grafana-server.siem
  printf '[Service]\nEnvironmentFile=-/etc/default/grafana-server.siem\n' >/etc/systemd/system/grafana-server.service.d/siem.conf
  svc_start grafana-server
  wait_port 3000 120
}

sso_ok() {
  local issuer; issuer="$(kv_get keycloak/realm_ready)" || return 1
  curl -fsS --cacert "$SIEM_TLS/ca.crt" "$issuer/.well-known/openid-configuration" >/dev/null || return 1
  curl -fsS http://127.0.0.1:3000/login | grep -q generic_oauth
}

role_health() {
  if [[ "$(planned_count keycloak)" != 0 ]]; then
    hc_int "Keycloak SSO -> Grafana" keycloak monitoring sso_ok
  fi
  hc_svc prometheus
  hc_svc grafana-server
  hc_http "Prometheus sẵn sàng" http://127.0.0.1:9090/-/ready
  hc_http "Grafana khoẻ" http://127.0.0.1:3000/api/health
  hc_int "node_exporter mọi node -> Prometheus" common monitoring bash -c "curl -fsS 'http://127.0.0.1:9090/api/v1/query?query=up%7Bjob%3D%22siem-nodes%22%7D' \
    | python3 -c 'import json,sys;r=json.load(sys.stdin)[\"data\"][\"result\"];sys.exit(0 if r and all(x[\"value\"][1]==\"1\" for x in r) else 1)'"
}
