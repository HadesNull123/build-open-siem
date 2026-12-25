#!/usr/bin/env bash
# Shared functions for the 3 Wazuh roles. Based on the official wazuh-install.sh (assisted installation):
# node indexer-1 generates wazuh-install-files.tar (certificates + passwords) from the config.yml built by the
# bootstrap server, then uploads it so the other Wazuh nodes can download it.
# Wazuh 4.14 and 5.0 (plan option wazuh_major) use the same flow; the differences are kept in the w5 branches.
# shellcheck disable=SC2046
W_DIR="$SIEM_HOME/wazuh"
W_TAR="$W_DIR/wazuh-install-files.tar"

wazuh5() { [[ "${WAZUH_MAJOR:-4}" == 5* ]]; }

wazuh_flags() {
  local f=()
  [[ "$(plan_opt wazuh_ignore_checks)" == True ]] && f+=(-i)
  # Wazuh 5's assistant stops when a tool it uses is missing (gawk, systemd, ...) unless it may install it
  wazuh5 && f+=(-id)
  echo "${f[@]}"
}

# Wazuh 5's installation assistant supports Ubuntu 24.04/26.04 (and RHEL 9/10, Amazon Linux 2023) for the central
# components; on another system it only warns and may fail later. Stop early with a clear message instead.
wazuh5_os_check() {
  wazuh5 || return 0
  [[ "$(plan_opt wazuh_ignore_checks)" == True ]] && return 0
  # shellcheck source=/dev/null
  . /etc/os-release
  [[ "$ID" == ubuntu && ( "$VERSION_ID" == 24.04 || "$VERSION_ID" == 26.04 ) ]] \
    || die "Wazuh 5 central components need Ubuntu 24.04 or 26.04 (this machine runs ${PRETTY_NAME:-$ID $VERSION_ID}). Use such a machine, or the option wazuh_ignore_checks for a lab"
}

wazuh_prepare() {
  wazuh5_os_check
  mkdir -p "$W_DIR"
  if [[ ! -s "$W_DIR/wazuh-install.sh" ]]; then
    download "$WAZUH_INSTALL_URL" "$W_DIR/wazuh-install.sh"
  fi
  # Wait until the bootstrap server has enough Wazuh nodes to build config.yml
  local start; start=$(date +%s)
  while ! api GET /api/v1/wazuh/config.yml >"$W_DIR/config.yml" 2>/dev/null; do
    local why; why="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1])).get("detail",""))' "$W_DIR/config.yml" 2>/dev/null || true)"
    report_state "$CUR_ROLE" waiting "$CUR_STEP" 5 "${why:-Waiting for the bootstrap server to build config.yml}" debug
    (( $(date +%s) - start > 14400 )) && die "Timed out waiting for all Wazuh nodes"
    sleep 15
  done
  echo "config.yml:"; cat "$W_DIR/config.yml"
  if [[ -s "$W_TAR" ]]; then return 0; fi
  if secret_get wazuh/wazuh-install-files.tar >"$W_TAR.tmp" 2>/dev/null; then
    mv "$W_TAR.tmp" "$W_TAR"; return 0
  fi
  rm -f "$W_TAR.tmp"
  if [[ "$(json_get "$SIEM_ETC/node.json" "d['roles'].get('wazuh-indexer',{}).get('ordinal',0)")" == 1 ]]; then
    note "Node indexer-1 generates certificates and passwords for the whole Wazuh cluster"
    (cd "$W_DIR" && bash wazuh-install.sh --generate-config-files $(wazuh_flags))
    # Wazuh 5 keeps the root CA key in wazuh-ca/ next to the script (needed to add nodes or renew certificates):
    # root only, on indexer-1 only, never uploaded
    [[ -d "$W_DIR/wazuh-ca" ]] && chmod 700 "$W_DIR/wazuh-ca"
    secret_put wazuh/wazuh-install-files.tar "$W_TAR" create_only || {
      # Another node uploaded first (rare): use the copy on the bootstrap server so everyone matches
      secret_get wazuh/wazuh-install-files.tar >"$W_TAR"
    }
  else
    note "Waiting for indexer-1 to generate wazuh-install-files.tar"
    secret_wait wazuh/wazuh-install-files.tar "$W_TAR" 14400
  fi
  chmod 600 "$W_TAR"
}

# wazuh_pw USERNAME -> password from the tar (Wazuh 4: wazuh-passwords.txt; Wazuh 5: credentials.env). The Wazuh 4
# user names are kept as the interface: admin, kibanaserver, wazuh (API), wazuh-wui (dashboard's API user, called
# wazuh-internal-client in Wazuh 5).
wazuh_pw() {
  if wazuh5; then
    local key
    case "$1" in
      admin) key=WAZUH_INDEXER_ADMIN_PASSWORD ;;
      kibanaserver) key=WAZUH_INDEXER_KIBANASERVER_PASSWORD ;;
      wazuh-manager|wazuh-indexer-manager) key=WAZUH_INDEXER_MANAGER_PASSWORD ;;
      wazuh) key=WAZUH_MANAGER_API_PASSWORD ;;
      wazuh-wui|wazuh-internal-client) key=WAZUH_MANAGER_WUI_PASSWORD ;;
      *) return 1 ;;
    esac
    tar -xOf "$W_TAR" wazuh-install-files/credentials.env | sed -n "s/^${key}=//p" | head -1 | sed "s/^['\"]//; s/['\"]$//"
    return 0
  fi
  tar -xOf "$W_TAR" wazuh-install-files/wazuh-passwords.txt \
    | awk -v u="$1" '$0 ~ "username: *.?"u".?$" {getline; sub(/.*password: *.?/, ""); sub(/.?$/, ""); print; exit}'
}
# The API user the installer's checks log in with
wazuh_api_user() { if wazuh5; then echo wazuh-internal-client; else echo wazuh-wui; fi; }
wazuh_root_ca() {
  local caf="$W_DIR/root-ca.pem"
  [[ -s "$caf" ]] || tar -xOf "$W_TAR" wazuh-install-files/root-ca.pem >"$caf"
  echo "$caf"
}
