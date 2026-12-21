#!/usr/bin/env bash
# Keycloak (SSO + MFA) chạy bằng docker compose cùng PostgreSQL. HTTPS 8443 bằng chứng chỉ của CA cụm.
# shellcheck disable=SC2034
STEPS=(docker files start realm)
D=/opt/siem/keycloak

s_docker() { install_docker; }

s_files() {
  mkdir -p "$D/tls"
  ensure_node_cert
  install -m 644 "$SIEM_TLS/node-chain.crt" "$D/tls/tls.crt"
  install -m 640 -o 1000 -g 0 "$SIEM_TLS/node.key" "$D/tls/tls.key"
  local env="$D/.env"
  (umask 077; touch "$env")
  env_secret "$env" POSTGRES_PASSWORD keycloak/postgres_password 32
  env_secret "$env" KC_BOOTSTRAP_ADMIN_PASSWORD keycloak/admin_password 24
  env_set "$env" KC_HOSTNAME "https://$(my_ip):8443"
  cat >"$D/docker-compose.yml" <<YAML
# Sinh bởi siem-installer
services:
  postgres:
    image: $POSTGRES_IMAGE
    restart: unless-stopped
    environment:
      POSTGRES_DB: keycloak
      POSTGRES_USER: keycloak
      POSTGRES_PASSWORD: \${POSTGRES_PASSWORD}
    volumes: [pgdata:/var/lib/postgresql/data]
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U keycloak"]
      interval: 10s
      retries: 10
  keycloak:
    image: $KEYCLOAK_IMAGE
    command: ["start"]
    restart: unless-stopped
    depends_on:
      postgres: {condition: service_healthy}
    environment:
      KC_DB: postgres
      KC_DB_URL: jdbc:postgresql://postgres:5432/keycloak
      KC_DB_USERNAME: keycloak
      KC_DB_PASSWORD: \${POSTGRES_PASSWORD}
      KC_HOSTNAME: \${KC_HOSTNAME}
      KC_HTTP_ENABLED: "false"
      KC_HTTPS_CERTIFICATE_FILE: /opt/keycloak/conf/tls/tls.crt
      KC_HTTPS_CERTIFICATE_KEY_FILE: /opt/keycloak/conf/tls/tls.key
      KC_HEALTH_ENABLED: "true"
      KC_METRICS_ENABLED: "true"
      KC_BOOTSTRAP_ADMIN_USERNAME: admin
      KC_BOOTSTRAP_ADMIN_PASSWORD: \${KC_BOOTSTRAP_ADMIN_PASSWORD}
    ports:
      - "8443:8443"
      - "127.0.0.1:9000:9000"
    volumes: [./tls:/opt/keycloak/conf/tls:ro]
volumes:
  pgdata: {}
YAML
}

s_start() {
  (cd "$D" && docker compose pull -q && docker compose up -d)
  wait_http https://127.0.0.1:9000/health/ready 600 -k || die "Keycloak chưa sẵn sàng sau 10 phút"
  publish_fact keycloak_url "https://$(my_ip):8443/admin (user admin, secrets/keycloak/admin_password)"
}

kc_token() {
  local pw; pw="$(need_secret keycloak/admin_password)"
  curl -fsS --cacert "$SIEM_TLS/ca.crt" "https://$(my_ip):8443/realms/master/protocol/openid-connect/token" \
    --data-urlencode client_id=admin-cli --data-urlencode username=admin --data-urlencode "password=$pw" \
    --data-urlencode grant_type=password | python3 -c 'import json,sys;print(json.load(sys.stdin)["access_token"])'
}
kc_api() { # kc_api METHOD PATH [JSON]
  curl -sS -o /dev/null -w '%{http_code}' --cacert "$SIEM_TLS/ca.crt" -X "$1" \
    -H "Authorization: Bearer $(kc_token)" -H 'Content-Type: application/json' ${3:+-d "$3"} \
    "https://$(my_ip):8443/admin$2"
}
s_realm() {
  # Realm "siem" bắt buộc OTP, và client OIDC cho các giao diện nối được tự động (Grafana)
  local code
  code="$(kc_api POST /realms '{"realm":"siem","enabled":true,"bruteForceProtected":true,"otpPolicyType":"totp","requiredActions":[]}')"
  [[ "$code" == 201 || "$code" == 409 ]] || die "Không tạo được realm siem (HTTP $code)"
  kc_api PUT /realms/siem/required-actions/CONFIGURE_TOTP '{"alias":"CONFIGURE_TOTP","name":"Configure OTP","providerId":"CONFIGURE_TOTP","enabled":true,"defaultAction":true}' >/dev/null
  if [[ "$(planned_count monitoring)" != 0 ]]; then
    local mon sec
    mon="$(peers monitoring | awk '$1==1{print $3}')"
    sec="$(need_secret keycloak/grafana_client_secret 40 alnum)"
    code="$(kc_api POST /realms/siem/clients "$(python3 -c 'import json,sys
print(json.dumps({"clientId":"grafana","enabled":True,"protocol":"openid-connect","publicClient":False,
 "secret":sys.argv[2],"redirectUris":[f"http://{sys.argv[1]}:3000/login/generic_oauth"],
 "webOrigins":[f"http://{sys.argv[1]}:3000"],"standardFlowEnabled":True,"directAccessGrantsEnabled":False}))' "$mon" "$sec")")"
    [[ "$code" == 201 || "$code" == 409 ]] || die "Không tạo được client grafana (HTTP $code)"
  fi
  kv_put keycloak/realm_ready "https://$(my_ip):8443/realms/siem"
  integration "Keycloak -> Wazuh dashboard / Warpgate / MISP (SSO)" keycloak wazuh-dashboard manual \
    "Realm siem đã tạo; nối OIDC cho Wazuh dashboard (OpenSearch security config), Warpgate và MISP làm tay theo README"
}

role_health() {
  hc "mọi container Keycloak đang chạy" compose_running "$D"
  hc "Keycloak health/ready = UP" bash -c "curl -fsS -k https://127.0.0.1:9000/health/ready | grep -q UP"
  hc_http "OIDC realm siem trả lời qua TLS của CA cụm" "https://$(my_ip):8443/realms/siem/.well-known/openid-configuration" \
    --cacert "$SIEM_TLS/ca.crt"
  hc_http "OIDC realm master trả lời qua TLS của CA cụm" \
    "https://$(my_ip):8443/realms/master/.well-known/openid-configuration" --cacert "$SIEM_TLS/ca.crt"
}
