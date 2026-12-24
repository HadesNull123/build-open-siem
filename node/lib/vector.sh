#!/usr/bin/env bash
# Vector helpers shared by the log-pipeline role (forwarders) and the wazuh-server role (queue consumer).
# shellcheck disable=SC2034

# vector_pkg_version 0.63.0 -> the repository's package version of that release (such as 0.63.0-1)
vector_pkg_version() {
  apt-cache madison vector 2>/dev/null | awk -v w="$1" '{v=$3} v == w || index(v, w "-") == 1 {print v; exit}'
}

install_vector() {
  local want="" have
  if ! pkg_installed vector; then
    curl -fsSL "$VECTOR_SETUP_URL" -o /tmp/vector-setup.sh
    bash /tmp/vector-setup.sh
    [[ -n "${VECTOR_VERSION:-}" ]] && { want="$(vector_pkg_version "$VECTOR_VERSION")"; [[ -n "$want" ]] || die "Vector $VECTOR_VERSION is not in the Vector repository"; }
    apt_install "vector${want:+=$want}"
  elif apt_wait_lock && apt-get update 2>&1 | grep -i 'vector' | grep -qiE 'NO_PUBKEY|EXPKEYSIG|KEYEXPIRED|not signed|invalid signature'; then
    # Installed before the repository's key change (08/12/2026): add the new key, keep the repository as it is
    curl -fsSL "$VECTOR_SETUP_URL" -o /tmp/vector-setup.sh
    bash /tmp/vector-setup.sh --migrate || warn "Could not add the new Vector signing key: see vector.dev/deprecations"
  fi
  have="$(dpkg-query -W -f='${Version}' vector 2>/dev/null || true)"
  if [[ -n "${VECTOR_VERSION:-}" && "$have" != "$VECTOR_VERSION" && "$have" != "$VECTOR_VERSION"-* ]]; then
    # e.g. 0.64.0 installed by an earlier run: move to the tested release (a downgrade is allowed for this package)
    apt-mark unhold vector >/dev/null 2>&1 || true
    apt_wait_lock; apt-get update -qq || true
    want="$(vector_pkg_version "$VECTOR_VERSION")"
    if [[ -n "$want" ]]; then
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --allow-downgrades "vector=$want" \
        || warn "Could not install Vector $want (installed: $have)"
    else
      warn "Vector $VECTOR_VERSION is not in the Vector repository: keeping $have"
    fi
  fi
  [[ -n "${VECTOR_VERSION:-}" ]] && apt-mark hold vector >/dev/null 2>&1 || true
  vector --version
}

# Node certificate for Vector (mutual TLS to Kafka and on the syslog input)
vector_tls() {
  ensure_node_cert
  install -d -o vector -g vector -m 750 /etc/vector/tls
  install -o vector -g vector -m 640 "$SIEM_TLS/node-chain.crt" /etc/vector/tls/node.crt
  install -o vector -g vector -m 640 "$SIEM_TLS/node.key" /etc/vector/tls/node.key
  install -o vector -g vector -m 644 "$SIEM_TLS/ca.crt" /etc/vector/tls/ca.crt
}

# Vector as a service: restart on failure, file limit, start after the network; logs go to the journal
# Kafka client settings: mutual TLS with the cluster CA for the cluster's own brokers, or TLS + SASL/SCRAM
# for an existing Kafka (password from the vault, passed through /etc/default/vector, never in the YAML)
kafka_topic() { if ext_on kafka; then ext_get kafka topic; else echo siem-logs; fi; }
kafka_group() { if ext_on kafka; then ext_get kafka group; else echo siem-managers; fi; }
kafka_client_prepare() {
  ext_on kafka || return 0
  ext_get kafka ca_pem | install -o vector -g vector -m 644 /dev/stdin /etc/vector/tls/kafka-ca.crt
  touch /etc/default/vector; chmod 600 /etc/default/vector
  env_set /etc/default/vector SIEM_KAFKA_PASSWORD "$(need_secret external/kafka/password)"
}
kafka_auth_yaml() { # kafka_auth_yaml INDENT
  local i="$1"
  if ext_on kafka; then
    printf '%stls:\n%s  enabled: true\n%s  ca_file: /etc/vector/tls/kafka-ca.crt\n%ssasl:\n%s  enabled: true\n%s  mechanism: SCRAM-SHA-512\n%s  username: "%s"\n%s  password: "${SIEM_KAFKA_PASSWORD}"\n' \
      "$i" "$i" "$i" "$i" "$i" "$i" "$i" "$(ext_get kafka username)" "$i"
  else
    printf '%stls:\n%s  enabled: true\n%s  crt_file: /etc/vector/tls/node.crt\n%s  key_file: /etc/vector/tls/node.key\n%s  ca_file: /etc/vector/tls/ca.crt\n' \
      "$i" "$i" "$i" "$i" "$i"
  fi
}
kafka_servers() {
  if ext_on kafka; then ext_get kafka bootstrap_servers; else kv_wait kafka/bootstrap 21600; fi
}
# Validate with the same environment the service gets (passwords referenced as ${VAR})
vector_validate() { (set -a; [[ -r /etc/default/vector ]] && . /etc/default/vector; set +a; vector validate --no-environment "$1"); }

vector_unit_dropin() {
  mkdir -p /etc/systemd/system/vector.service.d
  cat >/etc/systemd/system/vector.service.d/siem.conf <<'UNIT'
[Unit]
After=network-online.target
Wants=network-online.target
[Service]
Restart=always
RestartSec=5
LimitNOFILE=65536
UNIT
  chmod 644 /etc/systemd/system/vector.service.d/siem.conf
}

# vector_consumer_yaml KAFKA_BOOTSTRAP SPOOL_DIR [PACER_ADDR]: queue consumer on a Wazuh manager. Reads siem-logs
# and hands the lines to siem-spool-pacer (127.0.0.1:5140), which appends them to the spool at the rate the
# manager can analyse. Kafka offsets are committed once a line is in Vector's disk buffer (end-to-end
# acknowledgements); when the pacer is full, the buffer fills and Vector stops reading, so a backlog stays
# in Kafka. SPOOL_DIR is kept for the call signature (the pacer owns the file).
vector_consumer_yaml() {
  cat <<YAML
# Generated by siem-installer: Kafka siem-logs -> spool file -> Wazuh logcollector
data_dir: /var/lib/vector
api:
  enabled: true
  address: 127.0.0.1:8686
sources:
  vector_metrics:
    type: internal_metrics
  kafka_in:
    type: kafka
    bootstrap_servers: "$1"
    group_id: "$(kafka_group)"
    topics: ["$(kafka_topic)"]
    auto_offset_reset: earliest
    decoding:
      codec: bytes
    metrics:
      topic_lag_metric: true
$(kafka_auth_yaml "    ")
sinks:
  spool:
    type: socket
    mode: tcp
    address: "${3:-127.0.0.1:5140}"
    inputs: [kafka_in]
    encoding:
      codec: text
    framing:
      method: newline_delimited
    send_buffer_bytes: 16384
    buffer:
      type: disk
      max_size: 1073741824
      when_full: block
    # Kafka offsets are committed only once a line is in the disk buffer above
    acknowledgements:
      enabled: true
  prometheus:
    type: prometheus_exporter
    inputs: [vector_metrics]
    address: 0.0.0.0:9598
YAML
}
