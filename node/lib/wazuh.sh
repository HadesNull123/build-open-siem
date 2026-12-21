#!/usr/bin/env bash
# Hàm dùng chung cho 3 vai trò Wazuh. Dựa trên bộ cài chính thức wazuh-install.sh (assisted installation):
# node indexer-1 sinh wazuh-install-files.tar (chứng chỉ + mật khẩu) từ config.yml do máy chủ chung lập,
# rồi gửi lên máy chủ chung để các node Wazuh khác tải về.
# shellcheck disable=SC2046
W_DIR="$SIEM_HOME/wazuh"
W_TAR="$W_DIR/wazuh-install-files.tar"

wazuh_flags() {
  local f=()
  [[ "$(plan_opt wazuh_ignore_checks)" == True ]] && f+=(-i)
  echo "${f[@]}"
}

wazuh_prepare() {
  mkdir -p "$W_DIR"
  if [[ ! -s "$W_DIR/wazuh-install.sh" ]]; then
    download "$WAZUH_INSTALL_URL" "$W_DIR/wazuh-install.sh"
  fi
  # Chờ máy chủ chung có đủ node Wazuh để lập config.yml
  local start; start=$(date +%s)
  while ! api GET /api/v1/wazuh/config.yml >"$W_DIR/config.yml" 2>/dev/null; do
    local why; why="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("detail",""))' "$W_DIR/config.yml" 2>/dev/null || true)"
    report_state "$CUR_ROLE" waiting "$CUR_STEP" 5 "${why:-Đang chờ máy chủ chung lập config.yml}" debug
    (( $(date +%s) - start > 14400 )) && die "Hết thời gian chờ đủ node Wazuh"
    sleep 15
  done
  echo "config.yml:"; cat "$W_DIR/config.yml"
  if [[ -s "$W_TAR" ]]; then return 0; fi
  if secret_get wazuh/wazuh-install-files.tar >"$W_TAR.tmp" 2>/dev/null; then
    mv "$W_TAR.tmp" "$W_TAR"; return 0
  fi
  rm -f "$W_TAR.tmp"
  if [[ "$(json_get "$SIEM_ETC/node.json" "d['roles'].get('wazuh-indexer',{}).get('ordinal',0)")" == 1 ]]; then
    note "Node indexer-1 sinh chứng chỉ và mật khẩu cho cả cụm Wazuh"
    (cd "$W_DIR" && bash wazuh-install.sh --generate-config-files $(wazuh_flags))
    secret_put wazuh/wazuh-install-files.tar "$W_TAR" create_only || {
      # Node khác đã gửi trước (hiếm): dùng bản trên máy chủ chung cho thống nhất
      secret_get wazuh/wazuh-install-files.tar >"$W_TAR"
    }
  else
    note "Chờ indexer-1 sinh wazuh-install-files.tar"
    secret_wait wazuh/wazuh-install-files.tar "$W_TAR" 14400
  fi
  chmod 600 "$W_TAR"
}

# wazuh_pw USERNAME -> mật khẩu trong wazuh-passwords.txt
wazuh_pw() {
  tar -xOf "$W_TAR" wazuh-install-files/wazuh-passwords.txt \
    | awk -v u="$1" '$0 ~ "username: *.?"u".?$" {getline; sub(/.*password: *.?/, ""); sub(/.?$/, ""); print; exit}'
}
wazuh_root_ca() {
  local caf="$W_DIR/root-ca.pem"
  [[ -s "$caf" ]] || tar -xOf "$W_TAR" wazuh-install-files/root-ca.pem >"$caf"
  echo "$caf"
}
