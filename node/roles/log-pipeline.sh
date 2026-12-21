#!/usr/bin/env bash
# Vector: nhận syslog qua TLS (6514) và/hoặc đọc topic Kafka "siem-logs", đẩy về Wazuh manager (514/tcp).
# Tuỳ chọn archive log thô lên object storage S3-compatible có Object Lock: đặt các biến khi chạy install.sh
#   SIEM_ARCHIVE_S3_ENDPOINT SIEM_ARCHIVE_S3_BUCKET SIEM_ARCHIVE_S3_REGION SIEM_ARCHIVE_S3_KEY SIEM_ARCHIVE_S3_SECRET
# shellcheck disable=SC2034
STEPS=(install wait_manager tls config service)

s_install() {
  if ! pkg_installed vector; then
    curl -fsSL "$VECTOR_SETUP_URL" -o /tmp/vector-setup.sh
    bash /tmp/vector-setup.sh
    apt_install vector
  fi
  vector --version
}

s_wait_manager() { kv_wait wazuh/server/wazuh-1/ready 21600; }

s_tls() {
  ensure_node_cert
  install -d -o vector -g vector -m 750 /etc/vector/tls
  install -o vector -g vector -m 640 "$SIEM_TLS/node-chain.crt" /etc/vector/tls/node.crt
  install -o vector -g vector -m 640 "$SIEM_TLS/node.key" /etc/vector/tls/node.key
  install -o vector -g vector -m 644 "$SIEM_TLS/ca.crt" /etc/vector/tls/ca.crt
}

s_config() {
  local mgr kafka_bs inputs="syslog_tls" s3=""
  mgr="$(peers wazuh-server | awk '$1==1{print $3}')"
  kafka_bs="$(peers kafka | awk '{printf "%s%s:9092", (NR>1?",":""), $3}')"
  if [[ -n "${SIEM_ARCHIVE_S3_BUCKET:-}" ]]; then
    printf 'SIEM_ARCHIVE_S3_ENDPOINT=%q\nSIEM_ARCHIVE_S3_BUCKET=%q\nSIEM_ARCHIVE_S3_REGION=%q\nAWS_ACCESS_KEY_ID=%q\nAWS_SECRET_ACCESS_KEY=%q\n' \
      "${SIEM_ARCHIVE_S3_ENDPOINT:-}" "$SIEM_ARCHIVE_S3_BUCKET" "${SIEM_ARCHIVE_S3_REGION:-us-east-1}" \
      "${SIEM_ARCHIVE_S3_KEY:-}" "${SIEM_ARCHIVE_S3_SECRET:-}" >/tmp/s3.env
    secret_put log-pipeline/archive_s3.env /tmp/s3.env; rm -f /tmp/s3.env
  fi
  if secret_get log-pipeline/archive_s3.env >/etc/default/vector.s3 2>/dev/null; then
    chmod 600 /etc/default/vector.s3; s3=1
    grep -q vector.s3 /etc/default/vector 2>/dev/null || {
      cat /etc/default/vector.s3 >>/etc/default/vector; }
  else
    rm -f /etc/default/vector.s3
  fi
  {
    cat <<YAML
# Sinh bởi siem-installer
api:
  enabled: true
  address: 127.0.0.1:8686
sources:
  syslog_tls:
    type: syslog
    mode: tcp
    address: 0.0.0.0:6514
    tls:
      enabled: true
      crt_file: /etc/vector/tls/node.crt
      key_file: /etc/vector/tls/node.key
      ca_file: /etc/vector/tls/ca.crt
      verify_certificate: false
YAML
    if [[ -n "$kafka_bs" ]]; then
      inputs="syslog_tls, kafka_in"
      cat <<YAML
  kafka_in:
    type: kafka
    bootstrap_servers: "$kafka_bs"
    group_id: siem-vector
    topics: ["siem-logs"]
    tls:
      enabled: true
      crt_file: /etc/vector/tls/node.crt
      key_file: /etc/vector/tls/node.key
      ca_file: /etc/vector/tls/ca.crt
YAML
    fi
    cat <<YAML
sinks:
  wazuh:
    type: socket
    mode: tcp
    address: "$mgr:514"
    inputs: [$inputs]
    encoding:
      codec: text
    framing:
      method: newline_delimited
YAML
    if [[ -n "$s3" ]]; then
      cat <<YAML
  archive:
    type: aws_s3
    inputs: [$inputs]
    endpoint: "\${SIEM_ARCHIVE_S3_ENDPOINT}"
    bucket: "\${SIEM_ARCHIVE_S3_BUCKET}"
    region: "\${SIEM_ARCHIVE_S3_REGION}"
    key_prefix: "archive/%Y/%m/%d/"
    compression: gzip
    encoding:
      codec: json
YAML
    fi
  } >/etc/vector/vector.yaml
  vector validate --no-environment /etc/vector/vector.yaml
  publish_fact vector_syslog "$(my_ip):6514 (syslog TCP+TLS)"
}

s_service() {
  svc_start vector; wait_port 6514 60
  kv_put "forwarder/$(role_name log-pipeline)/ready" "$(my_ip):6514"
}

emit_e2e() {
  local n; n="$(e2e_nonce)"
  printf '<14>%s %s siem-e2e: SIEM-E2E-TEST nonce=%s source=vector\n' "$(date '+%b %e %H:%M:%S')" "$(hostname -s)" "$n" \
    | timeout 10 openssl s_client -quiet -connect 127.0.0.1:6514 -CAfile "$SIEM_TLS/ca.crt" >/dev/null 2>&1 || true
  kv_put "e2e/log-pipeline/$(hostname -s)" "$n"
}

role_health() {
  emit_e2e
  local mgr; mgr="$(peers wazuh-server | awk '$1==1{print $3}')"
  hc_svc vector
  hc_port 6514
  hc_http "Vector API báo khoẻ" http://127.0.0.1:8686/health
  hc "kết nối được Wazuh manager $mgr:514" timeout 5 bash -c "</dev/tcp/$mgr/514"
}
