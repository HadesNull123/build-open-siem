#!/usr/bin/env bash
# Vai trò thử nghiệm: không cài phần mềm, chỉ thử luồng đồng bộ với máy chủ chung
# (đăng ký, chờ đủ node, KV, secret, chứng chỉ, kiểm tra sức khoẻ). Chỉ bật khi test_mode.
# shellcheck disable=SC2034
STEPS=(cert secret barrier service kafka_client)

s_cert() {
  ensure_node_cert
  openssl verify -CAfile "$SIEM_TLS/ca.crt" "$SIEM_TLS/node.crt"
}
s_secret() {
  local me; me="$(role_name selftest)"
  secret_get selftest/shared_password 24 >"$SIEM_STATE/selftest/shared.pw"
  test -s "$SIEM_STATE/selftest/shared.pw"
  kv_put "selftest/$me/ready" "$(date -u +%FT%TZ)"
}
s_barrier() {
  local n; n="$(planned_count selftest)"
  note "Chờ đủ $n node selftest đăng ký"
  wait_peers selftest "$n" . 600
  local p
  while read -r _ p _ _; do kv_wait "selftest/$p/ready" 600 >/dev/null; done < <(peers selftest)
  note "Đã thấy đủ $n node selftest và secret dùng chung"
}
s_service() {
  # Dịch vụ HTTP nhỏ để có cổng thật cho máy chủ chung kiểm tra
  local port=$((18080 + $(role_ordinal selftest)))
  mkdir -p "$SIEM_PREFIX/opt/selftest"
  echo "selftest $(role_name selftest)" >"$SIEM_PREFIX/opt/selftest/index.html"
  cat >"/etc/systemd/system/siem-selftest-$(role_ordinal selftest).service" <<UNIT
[Unit]
Description=SIEM selftest web
[Service]
ExecStart=/usr/bin/python3 -m http.server $port --bind 127.0.0.1 --directory $SIEM_PREFIX/opt/selftest
[Install]
WantedBy=multi-user.target
UNIT
  mkdir -p /etc/systemd/system
  svc_start "siem-selftest-$(role_ordinal selftest)"
  wait_port "$port" 30
}

# Nếu cụm có Kafka: node này hỏi máy chủ chung Kafka ở đâu, gửi một bản tin qua mTLS bằng chứng chỉ của
# chính nó rồi đọc lại. Chứng minh luồng: khám phá dịch vụ -> TLS hai chiều giữa hai node -> dữ liệu đi qua Kafka.
s_kafka_client() {
  [[ "$(planned_count kafka)" != 0 ]] || { echo "Cụm không có Kafka"; return 0; }
  apt_install kcat
}
kafka_e2e() {
  local bs n
  bs="$(peers kafka | awk '{printf "%s%s:9092", (NR>1?",":""), $3}')"
  [[ -n "$bs" ]] || { echo "chưa có Kafka"; return 1; }
  n="$(e2e_nonce)"
  local tls=(-X security.protocol=ssl -X ssl.ca.location="$SIEM_TLS/ca.crt"
             -X ssl.certificate.location="$SIEM_TLS/node.crt" -X ssl.key.location="$SIEM_TLS/node.key")
  echo "SIEM-E2E-TEST nonce=$n source=$(hostname -s)" | kcat -b "$bs" "${tls[@]}" -P -t siem-healthcheck || return 1
  kcat -b "$bs" "${tls[@]}" -C -t siem-healthcheck -o -50 -e -q 2>/dev/null | grep -q "$n" || return 1
  echo "$(hostname -s) -> $bs: gửi và đọc lại $n qua mTLS"
}

role_health() {
  if [[ "$(planned_count kafka)" != 0 ]]; then
    hc_int "$(hostname -s) -> Kafka (mTLS, khám phá qua máy chủ chung)" selftest kafka kafka_e2e
  fi
  local port=$((18080 + $(role_ordinal selftest)))
  hc "chứng chỉ node do CA cụm cấp" openssl verify -CAfile "$SIEM_TLS/ca.crt" "$SIEM_TLS/node.crt"
  local remote; remote="$(secret_get selftest/shared_password 2>/dev/null || true)"
  hc "secret dùng chung giống nhau trên mọi node" test "$(cat "$SIEM_STATE/selftest/shared.pw")" = "$remote"
  hc_svc "siem-selftest-$(role_ordinal selftest)"
  hc_http "web selftest trả lời trên cổng $port" "http://127.0.0.1:$port/"
}
