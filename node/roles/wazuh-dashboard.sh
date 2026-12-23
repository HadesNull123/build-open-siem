#!/usr/bin/env bash
# Wazuh dashboard (web UI, port 443).
# shellcheck disable=SC2034,SC2046
# shellcheck source=../lib/wazuh.sh
source "$SIEM_HOME/bundle/lib/wazuh.sh"
STEPS=(prepare wait_server install vip)
# Re-run by install.sh --refresh: the floating address (option dashboard_vip) can be set or changed later
REFRESH_STEPS=(vip)

s_prepare() { wazuh_prepare; }
s_wait_server() {
  note "Waiting for the Wazuh manager master"
  kv_wait wazuh/server/wazuh-1/ready 14400
}
s_install() {
  local name; name="$(role_name wazuh-dashboard)"
  if pkg_installed wazuh-dashboard && svc_active wazuh-dashboard; then
    echo "wazuh-dashboard is installed"
  else
    local extra=()
    pkg_installed wazuh-dashboard && extra+=(-o)
    (cd "$W_DIR" && bash wazuh-install.sh --wazuh-dashboard "$name" $(wazuh_flags) "${extra[@]}")
  fi
  publish_fact wazuh_dashboard_url "https://$(my_ip)/ (user admin, password in secrets/wazuh/wazuh-install-files.tar)"
}

# Floating dashboard address (option dashboard_vip): analysts open one URL that moves to a healthy dashboard.
# The dashboards keep their saved objects in the indexer, so they all show the same thing; after a move the
# analyst signs in again. The certificate from the Wazuh installer names each machine's own address, so the
# browser warns about the name until you give the dashboards a certificate that also names the floating address.
s_vip() {
  vip_setup wazuh-dashboard "curl -fsk --max-time 4 -o /dev/null https://127.0.0.1/app/login"
  local v; v="$(vip_of wazuh-dashboard)"
  [[ -n "$v" ]] && publish_fact wazuh_dashboard_vip "https://$v/ (floating address, held by a healthy dashboard)"
  return 0
}

role_health() {
  hc_svc wazuh-dashboard
  hc_port 443
  # The dashboard uses the IP-based certificate from the Wazuh installer; the local check skips the host name
  hc_http "dashboard login page answers" "https://127.0.0.1/app/login" -k
  if [[ -n "$(vip_of wazuh-dashboard)" ]]; then
    hc_svc keepalived
  fi
  hc "dashboard reaches the indexer (api/status)" bash -c \
    "curl -fsS -k -u 'admin:$(wazuh_pw admin)' https://127.0.0.1/api/status | grep -q '\"state\":\"green\"'"
}
