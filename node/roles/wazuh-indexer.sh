#!/usr/bin/env bash
# Wazuh indexer (bản fork OpenSearch). Cài bằng bộ cài chính thức của Wazuh.
# shellcheck disable=SC2034,SC2046
# shellcheck source=../lib/wazuh.sh
source "$SIEM_HOME/bundle/lib/wazuh.sh"
STEPS=(prepare install start_cluster anomaly_detection)

s_prepare() { wazuh_prepare; }

s_install() {
  local name; name="$(role_name wazuh-indexer)"
  if pkg_installed wazuh-indexer && svc_active wazuh-indexer; then
    echo "wazuh-indexer đã cài và đang chạy"
  else
    local extra=()
    pkg_installed wazuh-indexer && extra+=(-o)   # lần trước cài dở: cài đè
    (cd "$W_DIR" && bash wazuh-install.sh --wazuh-indexer "$name" $(wazuh_flags) "${extra[@]}")
  fi
  kv_put "wazuh/indexer/$name/installed" "$(date -u +%FT%TZ)"
}

s_start_cluster() {
  if [[ "$(role_ordinal wazuh-indexer)" != 1 ]]; then
    echo "Chỉ indexer-1 khởi tạo bảo mật cụm"; return 0
  fi
  if kv_get wazuh/cluster_started >/dev/null 2>&1; then echo "Cụm đã khởi tạo"; return 0; fi
  local n p
  n="$(planned_count wazuh-indexer)"
  note "Chờ đủ $n indexer cài xong để khởi tạo cụm"
  while read -r _ p _ _; do kv_wait "wazuh/indexer/$p/installed" 14400 >/dev/null; done < <(peers wazuh-indexer)
  (cd "$W_DIR" && bash wazuh-install.sh --start-cluster $(wazuh_flags))
  kv_put wazuh/cluster_started "$(date -u +%FT%TZ)"
  publish_fact wazuh_indexer_url "https://$(my_ip):9200"
}

# OpenSearch Anomaly Detection (Apache 2.0, tuỳ chọn, thử nghiệm): bật bằng tuỳ chọn kế hoạch
# "opensearch_anomaly_detection": true. Plugin phải khớp đúng phiên bản OpenSearch bên trong Wazuh indexer.
s_anomaly_detection() {
  [[ "$(plan_opt opensearch_anomaly_detection)" == True ]] || { echo "Không bật (tuỳ chọn)"; return 0; }
  local bin=/usr/share/wazuh-indexer/bin/opensearch-plugin ver
  ver="$(ls /usr/share/wazuh-indexer/lib/ | sed -n 's/^opensearch-\([0-9.]*\)\.jar$/\1/p' | head -1)"
  [[ -n "$ver" ]] || die "Không đọc được phiên bản OpenSearch"
  for p in opensearch-job-scheduler opensearch-anomaly-detection; do
    "$bin" list | grep -q "^$p$" || "$bin" install --batch "org.opensearch.plugin:$p:${ver}.0"
  done
  svc_start wazuh-indexer
  wait_port 9200 300
}

role_health() {
  local n pw ca
  n="$(planned_count wazuh-indexer)"
  hc_svc wazuh-indexer
  hc_port 9200
  if ! kv_get wazuh/cluster_started >/dev/null 2>&1; then
    hc "cụm indexer đã khởi tạo (indexer-1 chạy --start-cluster)" false
    return
  fi
  pw="$(wazuh_pw admin)"; ca="$(wazuh_root_ca)"
  if [[ "$(plan_opt opensearch_anomaly_detection)" == True ]]; then
    hc "plugin Anomaly Detection đã nạp" bash -c "/usr/share/wazuh-indexer/bin/opensearch-plugin list | grep -q anomaly-detection"
  fi
  hc "cụm indexer xanh (green) và đủ $n node" bash -c "
    out=\$(curl -fsS --cacert '$ca' -u 'admin:$pw' 'https://$(my_ip):9200/_cluster/health') || exit 1
    echo \"\$out\"
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d[\"status\"]==\"green\" and d[\"number_of_nodes\"]==$n else 1)' \"\$out\""
}
