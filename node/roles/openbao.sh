#!/usr/bin/env bash
# OpenBao (MPL 2.0) lưu trữ Raft tích hợp, TLS bằng chứng chỉ của CA cụm.
# Node bao-1 khởi tạo (5 khoá unseal, cần 3), lưu init.json lên máy chủ chung để xuất bàn giao.
# shellcheck disable=SC2034
STEPS=(install wait_peers tls config service init_unseal)

addr() { echo "https://$(my_ip):8200"; }
bao_env() { export BAO_ADDR; BAO_ADDR="$(addr)"; export BAO_CACERT=/opt/openbao/tls/ca.crt; }

s_install() {
  if ! command -v bao >/dev/null; then
    url_exists "$OPENBAO_DEB_URL" || die "Không thấy $OPENBAO_DEB_URL, sửa OPENBAO_VERSION trong versions.env"
    download "$OPENBAO_DEB_URL" /tmp/openbao.deb
    apt_install /tmp/openbao.deb
    rm -f /tmp/openbao.deb
  fi
  bao version
}

s_wait_peers() { wait_peers openbao "$(planned_count openbao)" . 7200; }

s_tls() {
  ensure_node_cert
  install -d -o openbao -g openbao -m 750 /opt/openbao/tls /opt/openbao/data
  install -o openbao -g openbao -m 640 "$SIEM_TLS/node-chain.crt" /opt/openbao/tls/node.crt
  install -o openbao -g openbao -m 600 "$SIEM_TLS/node.key" /opt/openbao/tls/node.key
  install -o openbao -g openbao -m 644 "$SIEM_TLS/ca.crt" /opt/openbao/tls/ca.crt
}

s_config() {
  local me ip joins
  me="$(role_name openbao)"; ip="$(my_ip)"
  joins="$(peers openbao | awk -v me="$ip" '$3!=me{printf "  retry_join {\n    leader_api_addr = \"https://%s:8200\"\n    leader_ca_cert_file = \"/opt/openbao/tls/ca.crt\"\n  }\n", $3}')"
  cat >/etc/openbao/openbao.hcl <<HCL
# Sinh bởi siem-installer
ui = true
cluster_name = "$(json_get "$SIEM_ETC/node.json" "d['cluster_name']")"
storage "raft" {
  path    = "/opt/openbao/data"
  node_id = "$me"
$joins
}
listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_cert_file   = "/opt/openbao/tls/node.crt"
  tls_key_file    = "/opt/openbao/tls/node.key"
  tls_min_version = "tls12"
}
api_addr     = "https://$ip:8200"
cluster_addr = "https://$ip:8201"
HCL
  chown root:openbao /etc/openbao/openbao.hcl; chmod 640 /etc/openbao/openbao.hcl
}

s_service() { svc_start openbao; wait_port 8200 60; }

unseal_self() {
  bao_env
  local k
  for k in 0 1 2; do
    bao status -format=json 2>/dev/null | python3 -c 'import json,sys;sys.exit(0 if json.load(sys.stdin)["sealed"] else 1)' || return 0
    bao operator unseal "$(json_get /dev/stdin "d['unseal_keys_b64'][$k]" < <(secret_get openbao/init.json))" >/dev/null
  done
}

s_init_unseal() {
  bao_env
  if [[ "$(role_ordinal openbao)" == 1 ]]; then
    if ! bao status -format=json 2>/dev/null | python3 -c 'import json,sys;sys.exit(0 if json.load(sys.stdin)["initialized"] else 1)'; then
      local f; f="$(mktemp)"
      bao operator init -key-shares=5 -key-threshold=3 -format=json >"$f"
      secret_put openbao/init.json "$f" create_only
      shred -u "$f" 2>/dev/null || rm -f "$f"
      note "Đã khởi tạo OpenBao; khoá unseal và root token nằm trong gói bàn giao"
    fi
    unseal_self
    kv_put openbao/leader_ready "$(addr)"
  else
    kv_wait openbao/leader_ready 7200 >/dev/null
    secret_wait openbao/init.json /dev/null 7200
    # retry_join chỉ chạy khi node được unseal; thử vài lần chờ node tham gia Raft
    local i
    for i in $(seq 1 30); do unseal_self && break; sleep 10; done
  fi
  publish_fact openbao_url "$(addr)/ui"
}

role_health() {
  local n; n="$(planned_count openbao)"
  hc_svc openbao
  hc "đã khởi tạo và đã unseal" bash -c \
    "curl -fsS --cacert /opt/openbao/tls/ca.crt 'https://$(my_ip):8200/v1/sys/health?standbyok=true' >/dev/null"
  if [[ "$(role_ordinal openbao)" == 1 ]]; then
    local tok
    tok="$(secret_get openbao/init.json | python3 -c 'import json,sys;print(json.load(sys.stdin)["root_token"])')"
    BAO_TOKEN="$tok" hc "Raft đủ $n node" bash -c "
      export BAO_ADDR=https://$(my_ip):8200 BAO_CACERT=/opt/openbao/tls/ca.crt
      [ \"\$(bao operator raft list-peers -format=json | python3 -c 'import json,sys;print(len(json.load(sys.stdin)[\"data\"][\"config\"][\"servers\"]))')\" = $n ]"
  fi
}
