#!/usr/bin/env bash
# Wazuh agent: monitors this machine and reads extra logs declared by other roles (agent.d/*.xml).
# shellcheck disable=SC2034
STEPS=(wait_manager repo install e2e_source localfiles)
OSSEC=/var/ossec

s_wait_manager() {
  note "Waiting for the Wazuh manager master"
  kv_wait wazuh/server/wazuh-1/ready 21600 >/dev/null
}

s_repo() {
  install -d -m 0755 /usr/share/keyrings
  curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] ${WAZUH_APT_REPO} stable main" >/etc/apt/sources.list.d/wazuh.list
  apt_update
}

# Every agent gets all managers (automatic failover), starting at a different one per host so agents spread
# evenly across the managers without a load balancer.
managers() {
  peers wazuh-server | awk -v h="$(hostname -s | cksum | cut -d' ' -f1)" \
    '{ip[NR]=$3} END {n=NR; if (!n) exit; s=h%n; for (i=0; i<n; i++) printf "%s%s", (i ? "," : ""), ip[(s+i)%n+1]}'
}
master_ip() { peers wazuh-server | awk '$1==1{print $3}'; }

s_install() {
  ensure_node_cert   # brings the cluster CA, used to verify the manager during enrollment
  local ca=/usr/local/share/siem-installer/cluster-ca.pem   # public certificate, readable by the agent
  install -D -m 644 "$SIEM_TLS/ca.crt" "$ca"
  if pkg_installed wazuh-agent; then echo "Agent already installed"; else
    local pw mgrs master
    pw="$(need_secret common/wazuh_enrollment_password)"
    mgrs="$(managers)"; master="$(master_ip)"
    [[ -n "$mgrs" && -n "$master" ]] || die "No Wazuh manager address yet"
    WAZUH_MANAGER="$mgrs" WAZUH_REGISTRATION_SERVER="$master" WAZUH_REGISTRATION_PASSWORD="$pw" \
    WAZUH_REGISTRATION_CA="$ca" WAZUH_AGENT_NAME="$(hostname -s)" \
      apt_install "wazuh-agent=${WAZUH_AGENT_VERSION}"
    apt-mark hold wazuh-agent
  fi
  # Make sure the agent verifies the manager certificate (older packages ignore WAZUH_REGISTRATION_CA)
  if ! grep -q '<server_ca_path>' "$OSSEC/etc/ossec.conf"; then
    python3 - "$OSSEC/etc/ossec.conf" "$ca" <<'PY'
import sys
p, ca = sys.argv[1], sys.argv[2]
s = open(p).read()
if "<enrollment>" in s:
    s = s.replace("<enrollment>", "<enrollment>\n      <server_ca_path>%s</server_ca_path>" % ca, 1)
else:
    s = s.replace("</client>", "  <enrollment>\n      <enabled>yes</enabled>\n      <server_ca_path>%s</server_ca_path>\n    </enrollment>\n  </client>" % ca, 1)
open(p, "w").write(s)
PY
  fi
}

s_e2e_source() {
  # Dedicated log file for end-to-end test events: agent -> manager -> indexer (-> IRIS)
  touch /var/log/siem-e2e.log; chmod 640 /var/log/siem-e2e.log
  agent_dropin siem-e2e <<'XML'
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/siem-e2e.log</location>
  </localfile>
XML
  [[ -s "$SIEM_STATE/wazuh-agent/e2e.nonce" ]] || e2e_nonce >"$SIEM_STATE/wazuh-agent/e2e.nonce"
}

s_localfiles() {
  local conf="$OSSEC/etc/ossec.conf"
  # Remove the block previously added by the installer, then rewrite it from agent.d
  sed -i '/<!-- siem-installer:agent.d BEGIN -->/,/<!-- siem-installer:agent.d END -->/d' "$conf"
  # Agent buffer: a large queue rides out manager restarts; busy log producers (network sensor, DNS, mail)
  # may send up to 1000 events/s (the Wazuh maximum), the others keep the default 500 to protect the managers.
  local eps; eps="$(plan_opt agent_eps)"
  if [[ -z "$eps" ]]; then
    eps=500
    grep -qE '^(sensor|dns-rpz|mail-security)$' <<<"$(json_get "$SIEM_ETC/node.json" "chr(10).join(d.get('roles', []))")" && eps=1000
  fi
  {
    echo "<!-- siem-installer:agent.d BEGIN -->"
    echo "<ossec_config>"
    printf '  <client_buffer>\n    <disabled>no</disabled>\n    <queue_size>50000</queue_size>\n    <events_per_second>%s</events_per_second>\n  </client_buffer>\n' "$eps"
    if compgen -G "$SIEM_ETC/agent.d/*.xml" >/dev/null; then cat "$SIEM_ETC"/agent.d/*.xml; fi
    echo "</ossec_config>"
    echo "<!-- siem-installer:agent.d END -->"
  } >>"$conf"
  svc_start wazuh-agent
}

emit_e2e() {
  local n; n="$(cat "$SIEM_STATE/wazuh-agent/e2e.nonce")"
  printf '%s %s siem-e2e: SIEM-E2E-TEST nonce=%s source=agent\n' "$(date '+%b %e %H:%M:%S')" "$(hostname -s)" "$n" \
    >>/var/log/siem-e2e.log
  kv_put "e2e/wazuh-agent/$(hostname -s)" "$n"
}

role_health() {
  emit_e2e
  hc_svc wazuh-agent
  hc "agent connected to the manager" grep -q "status='connected'" "$OSSEC/var/run/wazuh-agentd.state"
  hc "agent verifies the manager certificate on enrollment" grep -q '<server_ca_path>' "$OSSEC/etc/ossec.conf"
}
