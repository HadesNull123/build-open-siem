#!/usr/bin/env bash
# GLPI Agent (GPLv2): sends this machine's hardware and software inventory to GLPI.
# shellcheck disable=SC2034
STEPS=(wait_server install config)
s_wait_server() { kv_wait glpi/url 21600 >/dev/null; }
s_install() { apt_install glpi-agent; }
s_config() {
  mkdir -p /etc/glpi-agent/conf.d
  echo "server = $(kv_get glpi/url)/front/inventory.php" >/etc/glpi-agent/conf.d/siem.cfg
  echo "tag = $(json_get "$SIEM_ETC/node.json" "d['cluster_name']")" >>/etc/glpi-agent/conf.d/siem.cfg
  svc_start glpi-agent
  glpi-agent --force || warn "The first inventory upload failed, the agent will retry"
}
role_health() {
  hc_svc glpi-agent
  hc "GLPI server configured" grep -q '^server = http' /etc/glpi-agent/conf.d/siem.cfg
}
