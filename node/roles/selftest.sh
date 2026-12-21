#!/usr/bin/env bash
# Test role: installs no software, only exercises the sync with the bootstrap server
# (registration, waiting for peers, KV, secrets, certificates, health checks). Only enabled in test_mode.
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
  note "Waiting for $n selftest nodes to register"
  wait_peers selftest "$n" . 600
  local p
  while read -r _ p _ _; do kv_wait "selftest/$p/ready" 600 >/dev/null; done < <(peers selftest)
  note "Saw all $n selftest nodes and the shared secret"
}
s_service() {
  # Small HTTP service so the bootstrap server has a real port to check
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

# If the cluster has Kafka: this node asks the bootstrap server where Kafka is, sends a message over mTLS with its
# own certificate and reads it back. Proves the flow: service discovery -> mutual TLS between two nodes -> data through Kafka.
s_kafka_client() {
  [[ "$(planned_count kafka)" != 0 ]] || { echo "The cluster has no Kafka"; return 0; }
  apt_install kcat
}
kafka_e2e() {
  local bs n
  bs="$(peers kafka | awk '{printf "%s%s:9092", (NR>1?",":""), $3}')"
  [[ -n "$bs" ]] || { echo "no Kafka yet"; return 1; }
  n="$(e2e_nonce)"
  local tls=(-X security.protocol=ssl -X ssl.ca.location="$SIEM_TLS/ca.crt"
             -X ssl.certificate.location="$SIEM_TLS/node.crt" -X ssl.key.location="$SIEM_TLS/node.key")
  echo "SIEM-E2E-TEST nonce=$n source=$(hostname -s)" | kcat -b "$bs" "${tls[@]}" -P -t siem-healthcheck || return 1
  kcat -b "$bs" "${tls[@]}" -C -t siem-healthcheck -o -50 -e -q 2>/dev/null | grep -q "$n" || return 1
  echo "$(hostname -s) -> $bs: produced and read back $n over mTLS"
}

role_health() {
  if [[ "$(planned_count kafka)" != 0 ]]; then
    hc_int "$(hostname -s) -> Kafka (mTLS, discovered through the bootstrap server)" selftest kafka kafka_e2e
  fi
  local port=$((18080 + $(role_ordinal selftest)))
  hc "node certificate issued by the cluster CA" openssl verify -CAfile "$SIEM_TLS/ca.crt" "$SIEM_TLS/node.crt"
  local remote; remote="$(secret_get selftest/shared_password 2>/dev/null || true)"
  hc "shared secret identical on every node" test "$(cat "$SIEM_STATE/selftest/shared.pw")" = "$remote"
  hc_svc "siem-selftest-$(role_ordinal selftest)"
  hc_http "selftest web answers on port $port" "http://127.0.0.1:$port/"
}
