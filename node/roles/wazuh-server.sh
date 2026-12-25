#!/usr/bin/env bash
# Wazuh manager (server). Node wazuh-1 is the master, the next nodes are workers.
# Wazuh 4.14: manager + Filebeat, agents on 1514/1515 with the enrollment password, logcollector reads the queue spool.
# Wazuh 5.0 (plan option wazuh_major): the manager writes to the indexer itself and has no log reader, so every
# manager also runs a local Wazuh 5 agent (it monitors the manager machine, which Wazuh 5 no longer does as agent
# 000) and that agent reads the queue spool. Agents enroll with a token over HTTPS 1517; 1514/1515 are turned off.
# shellcheck disable=SC2034,SC2046
# shellcheck source=../lib/wazuh.sh
source "$SIEM_HOME/bundle/lib/wazuh.sh"
# shellcheck source=../lib/vector.sh
source "$SIEM_HOME/bundle/lib/vector.sh"
STEPS=(prepare wait_indexer install enrollment syslog_input queue_consumer local_rules integrations)
# Re-run by install.sh --refresh when machines or modules are added to the cluster later
REFRESH_STEPS=(syslog_input integrations)
# Wazuh 5: --refresh on wazuh-1 also mints new enrollment tokens (they expire after wazuh5_token_days)
if wazuh5; then REFRESH_STEPS+=(enrollment); fi
SPOOL=/var/ossec/logs/siem-queue
OSSEC=/var/ossec                      # Wazuh 4 manager, or the local Wazuh 5 agent
W5_ETC=/etc/wazuh-manager             # Wazuh 5 manager configuration
W5_HOME=/var/wazuh-manager
W5_CONF=$W5_ETC/wazuh-manager.conf

s_prepare() { wazuh_prepare; }

s_wait_indexer() {
  note "Waiting for the indexer cluster to initialise"
  kv_wait wazuh/cluster_started 14400
}

s_install() {
  local name; name="$(role_name wazuh-server)"
  if [[ "$(role_ordinal wazuh-server)" != 1 ]]; then
    note "Waiting for master wazuh-1 to finish installing"
    kv_wait wazuh/server/wazuh-1/installed 14400
  fi
  if pkg_installed wazuh-manager && svc_active wazuh-manager; then
    echo "wazuh-manager is installed and running"
  else
    local extra=()
    pkg_installed wazuh-manager && extra+=(-o)
    if wazuh5; then
      (cd "$W_DIR" && bash wazuh-install.sh --wazuh-manager "$name" $(wazuh_flags) "${extra[@]}")
    else
      (cd "$W_DIR" && bash wazuh-install.sh --wazuh-server "$name" $(wazuh_flags) "${extra[@]}")
    fi
  fi
  kv_put "wazuh/server/$name/installed" "$(date -u +%FT%TZ)"
}

s_enrollment() {
  if wazuh5; then w5_enrollment; return; fi
  # Agents need a password to enroll (the installer default is no password)
  secret_get common/wazuh_enrollment_password >"$OSSEC/etc/authd.pass"
  chown root:wazuh "$OSSEC/etc/authd.pass"; chmod 640 "$OSSEC/etc/authd.pass"
  sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|' "$OSSEC/etc/ossec.conf"
  grep -q '<use_password>yes</use_password>' "$OSSEC/etc/ossec.conf" || die "Could not enable use_password in ossec.conf"
  # Enrollment TLS uses this node's certificate from the cluster CA instead of the self-signed one, so agents
  # can verify they talk to a real manager before sending the enrollment password (agents get the CA).
  ensure_node_cert
  install -m 640 -o root -g wazuh "$SIEM_TLS/node-chain.crt" "$OSSEC/etc/sslmanager.cert"
  install -m 640 -o root -g wazuh "$SIEM_TLS/node.key" "$OSSEC/etc/sslmanager.key"
  svc_start wazuh-manager
}

# 514/tcp syslog listener: only when logs reach the manager straight from forwarders or devices (no queue, or
# log_path direct). On the queue path every line arrives through the local spool, so the port stays closed.
manager_syslog() { [[ "$(json_get "$SIEM_ETC/node.json" "d.get('manager_syslog', True)")" == True ]]; }

s_syslog_input() {
  if wazuh5; then
    # Wazuh 5 has no syslog listener: every log line reaches it through the queue and the local agent
    wait_port 1517 180 || die "The Wazuh 5 manager does not listen on 1517"
    kv_put "wazuh/server/$(role_name wazuh-server)/ready" "$(my_ip)"
    publish_fact wazuh_manager "$(my_ip) (Wazuh 5: agents enroll and connect on 1517/tcp HTTPS, API 55000)"
    return 0
  fi
  local cidr; cidr="$(plan_opt trusted_cidr)"
  if ! manager_syslog; then
    if grep -q 'siem-installer: syslog' "$OSSEC/etc/ossec.conf"; then
      # Installed by 0.2.x: remove the listener, the queue path does not use it
      python3 - "$OSSEC/etc/ossec.conf" <<'PY'
import re, sys
p = sys.argv[1]; t = open(p).read()
t = re.sub(r"\n?<ossec_config>\s*<!-- siem-installer: syslog.*?</ossec_config>\n?", "\n", t, flags=re.S)
open(p, "w").write(t)
PY
      svc_start wazuh-manager
    fi
    echo "Logs arrive through the queue: no syslog listener on 514"
    return 0
  fi
  if ! grep -q 'siem-installer: syslog' "$OSSEC/etc/ossec.conf"; then
    cat >>"$OSSEC/etc/ossec.conf" <<XML

<ossec_config>
  <!-- siem-installer: syslog from Vector, Falcosidekick, network devices -->
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>tcp</protocol>
    <allowed-ips>$cidr</allowed-ips>
  </remote>
</ossec_config>
XML
  fi
  svc_start wazuh-manager
  wait_port 1514 180
  local name; name="$(role_name wazuh-server)"
  kv_put "wazuh/server/$name/ready" "$(my_ip)"
  publish_fact wazuh_manager "$(my_ip) (agents 1514/tcp, enrollment 1515/tcp, API 55000)"
}

# Local rules and decoders for the sources the installer wires in
# Queue consumer: when the cluster has Kafka, this manager reads siem-logs itself (consumer group
# siem-managers) into one spool file that its own logcollector reads. Nothing travels over the network
# after Kafka, so a manager crash or restart loses no log: Kafka keeps what was not written yet, the spool
# keeps what logcollector has not read yet. logcollector reads at most manager_max_eps lines per second,
# which protects the analysis engine. With 3 or more managers the master (wazuh-1) does not consume.
consumes_queue() {
  queue_planned && [[ "$(plan_opt log_path)" != direct ]] || return 1
  [[ "$(role_ordinal wazuh-server)" != 1 || "$(planned_count wazuh-server)" -lt 3 ]]
}
s_queue_consumer() {
  if wazuh5; then w5_local_agent; fi
  consumes_queue || { echo "This manager does not read the queue"; return 0; }
  local bs eps
  note "Waiting for the Kafka topic siem-logs"
  bs="$(kafka_servers)" || die "Kafka never became ready"
  install_vector
  vector_tls
  kafka_client_prepare
  install -d -o vector -g wazuh -m 2750 "$SPOOL"   # group wazuh: the Wazuh 4 manager or the Wazuh 5 agent; setgid: a file the pacer creates stays readable by wazuh
  spool_drain_old
  # The file must exist before logcollector starts: a file that appears later is read from the position it
  # has when logcollector first sees it (up to a minute later), and the lines written before are skipped
  # (measured in tests/pipeline-load-test.sh soak)
  [[ -e "$SPOOL/siem-queue.log" ]] || install -o vector -g wazuh -m 640 /dev/null "$SPOOL/siem-queue.log"
  eps="$(plan_opt manager_max_eps)"; eps="${eps:-4500}"
  spool_pacer_install "$eps"
  vector_consumer_yaml "$bs" "$SPOOL" >/etc/vector/vector.yaml
  chown root:vector /etc/vector/vector.yaml; chmod 640 /etc/vector/vector.yaml
  vector_validate /etc/vector/vector.yaml
  vector_unit_dropin
  svc_start vector
  # logcollector reads as fast as it can; the pacer above is what limits the rate.
  # queue_size: logcollector reads up to max_lines per 2-second loop into its output queue; the default queue
  # (1024 lines) overflows and drops lines at a few thousand events/s (measured in tests/pipeline-rig.sh)
  touch "$OSSEC/etc/local_internal_options.conf"
  sed -i '/^logcollector\.max_lines=/d; /^logcollector\.queue_size=/d' "$OSSEC/etc/local_internal_options.conf"
  printf 'logcollector.max_lines=%s\nlogcollector.queue_size=220000\n' "$(( eps * 2 ))" >>"$OSSEC/etc/local_internal_options.conf"
  # Replace the block on every run, so a node installed by an older release (one file per day) is moved to
  # the single spool file; Vector and logcollector both restart below
  python3 - "$OSSEC/etc/ossec.conf" <<'PY'
import re, sys
p = sys.argv[1]
s = open(p).read()
s = re.sub(r"\n*<ossec_config>\s*<!-- siem-installer: queue spool.*?</ossec_config>\n?", "\n", s, flags=re.S)
open(p, "w").write(s)
PY
  if ! grep -q 'siem-installer: queue spool' "$OSSEC/etc/ossec.conf"; then
    cat >>"$OSSEC/etc/ossec.conf" <<XML

<ossec_config>
  <!-- siem-installer: queue spool (Kafka siem-logs written by the local Vector consumer) -->
  <localfile>
    <log_format>syslog</log_format>
    <location>$SPOOL/siem-queue.log</location>
    <!-- one file, written only by siem-spool-pacer at a fixed rate and emptied by it once fully read -->
    <only-future-events>no</only-future-events>
  </localfile>
</ossec_config>
XML
  fi
  (cd "$OSSEC" && bin/wazuh-logcollector -t) || die "Wazuh refused the spool configuration"
  if wazuh5; then svc_start wazuh-agent; else svc_start wazuh-manager; fi
  publish_fact queue_consumer "$(hostname -s): Kafka $(kafka_topic) -> $SPOOL -> logcollector (max $eps events/s)"
}

s_local_rules() {
  if wazuh5; then
    # Wazuh 5 rules are Sigma rules in the indexer's content manager; the rules below are Wazuh 4 XML rules.
    # Falco, OpenCanary and MISP events are still indexed (as unclassified events when no integration decodes them).
    echo "Wazuh 5: the installer's Wazuh 4 rules (Falco, OpenCanary, MISP IOC) are not installed"
    return 0
  fi
  cat >"$OSSEC/etc/decoders/siem_decoders.xml" <<'XML'
<!-- siem-installer: Falco through Falcosidekick (syslog, JSON payload) -->
<decoder name="falco">
  <program_name>^falco|^Falco</program_name>
</decoder>
<decoder name="falco-json">
  <parent>falco</parent>
  <plugin_decoder offset="after_parent">JSON_Decoder</plugin_decoder>
</decoder>
XML
  cat >"$OSSEC/etc/rules/siem_rules.xml" <<'XML'
<group name="siem_installer,">
  <!-- End-to-end test events generated by the installer (agent, Vector, Kafka) -->
  <rule id="100900" level="10">
    <match>SIEM-E2E-TEST</match>
    <description>SIEM end-to-end test event: $(full_log)</description>
    <group>siem_e2e,</group>
  </rule>
  <!-- Falco: priority Critical/Error -> 12, Warning -> 7, others 5 -->
  <rule id="100910" level="5">
    <decoded_as>falco</decoded_as>
    <description>Falco: $(output)</description>
    <group>falco,kubernetes,</group>
  </rule>
  <rule id="100911" level="7">
    <if_sid>100910</if_sid>
    <field name="priority">Warning|Notice</field>
    <description>Falco warning: $(output)</description>
    <group>falco,kubernetes,</group>
  </rule>
  <rule id="100912" level="12">
    <if_sid>100910</if_sid>
    <field name="priority">Critical|Error|Alert|Emergency</field>
    <description>Falco critical: $(output)</description>
    <group>falco,kubernetes,</group>
  </rule>
  <!-- OpenCanary: any interaction with a decoy is suspicious -->
  <rule id="100920" level="12">
    <decoded_as>json</decoded_as>
    <field name="node_id">^canary-</field>
    <description>OpenCanary: honeypot $(node_id) touched from $(src_host)</description>
    <group>honeypot,opencanary,</group>
  </rule>
  <!-- Vector archive / syslog: MISP IOC matching the source IP -->
  <rule id="100930" level="12">
    <if_group>authentication_failed|web|sshd</if_group>
    <list field="srcip" lookup="address_match_key">etc/lists/misp-ip</list>
    <description>Source IP $(srcip) is a known IOC from MISP</description>
    <group>misp,ioc,</group>
  </rule>
</group>
XML
  mkdir -p "$OSSEC/etc/lists"
  [[ -s "$OSSEC/etc/lists/misp-ip" ]] || echo "203.0.113.255:placeholder" >"$OSSEC/etc/lists/misp-ip"
  if ! grep -q 'etc/lists/misp-ip' "$OSSEC/etc/ossec.conf"; then
    sed -i '0,/<list>etc\/lists\/audit-keys<\/list>/s//<list>etc\/lists\/audit-keys<\/list>\n    <list>etc\/lists\/misp-ip<\/list>/' "$OSSEC/etc/ossec.conf"
  fi
  chown -R wazuh:wazuh "$OSSEC/etc/decoders/siem_decoders.xml" "$OSSEC/etc/rules/siem_rules.xml" "$OSSEC/etc/lists"
  "$OSSEC/bin/wazuh-analysisd" -t
  svc_start wazuh-manager
}

has_role_planned() { role_available "$1"; }   # installed by the cluster or an existing one (brownfield)

s_integrations() {
  local changed=0 master=0
  [[ "$(role_ordinal wazuh-server)" == 1 ]] && master=1
  if wazuh5; then
    # Wazuh 5 removed integration scripts (integratord) and CDB lists: alerts leave through the indexer's
    # alerting monitors and notification channels, which need choices only the operator can make
    if ((master)); then
      local r
      for r in dfir-iris misp shuffle; do
        has_role_planned "$r" || continue
        integration "Wazuh -> $r" wazuh-server "$r" manual \
          "Wazuh 5: create an alerting monitor on wazuh-findings-v5-* with a webhook notification channel to $r in the Wazuh dashboard (Alerting, Notifications); the Wazuh 4 integration script does not exist in Wazuh 5"
      done
    fi
    return 0
  fi
  # Wazuh -> DFIR-IRIS on EVERY manager: each manager raises the alerts of its own agents, and integrations
  # in ossec.conf are not synchronised by the Wazuh cluster.
  if has_role_planned dfir-iris; then
    local iris key
    iris="$(kv_wait integration/iris_url 21600)"
    key="$(need_secret dfir-iris/api_key)"
    install -m 750 -o root -g wazuh /dev/stdin "$OSSEC/integrations/custom-iris" <<'SH'
#!/bin/sh
WPYTHON_BIN="framework/python/bin/python3"
DIR_NAME="$(cd "$(dirname "$0")/.." && pwd)"
exec "${DIR_NAME}/${WPYTHON_BIN}" "${DIR_NAME}/integrations/custom-iris.py" "$@"
SH
    install -m 750 -o root -g wazuh /dev/stdin "$OSSEC/integrations/custom-iris.py" <<'PY'
# siem-installer: send Wazuh alerts to DFIR-IRIS (POST /alerts/add)
import json, ssl, sys, urllib.request
alert_file, api_key, hook_url = sys.argv[1], sys.argv[2], sys.argv[3]
a = json.load(open(alert_file))
lvl = int(a.get("rule", {}).get("level", 0))
sev = 6 if lvl >= 13 else 5 if lvl >= 11 else 4 if lvl >= 8 else 3
body = {
    "alert_title": f"Wazuh {a['rule'].get('id')}: {a['rule'].get('description', '')[:200]}",
    "alert_description": a.get("full_log", "")[:4000],
    "alert_source": "Wazuh",
    "alert_source_ref": a.get("id", ""),
    "alert_source_link": "",
    "alert_severity_id": sev,
    "alert_status_id": 2,
    "alert_customer_id": 1,
    "alert_source_event_time": a.get("timestamp", ""),
    "alert_source_content": a,
    "alert_tags": "wazuh," + ",".join(a.get("rule", {}).get("groups", [])),
}
ctx = ssl.create_default_context()
ctx.check_hostname = False          # IRIS uses its own self-signed certificate
ctx.verify_mode = ssl.CERT_NONE
req = urllib.request.Request(hook_url.rstrip("/") + "/alerts/add", data=json.dumps(body).encode(),
                             headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"})
urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx)).open(req, timeout=20).read()
PY
    sed -i '/<!-- siem-installer:iris BEGIN -->/,/<!-- siem-installer:iris END -->/d' "$OSSEC/etc/ossec.conf"
    cat >>"$OSSEC/etc/ossec.conf" <<XML
<!-- siem-installer:iris BEGIN -->
<ossec_config>
  <integration>
    <name>custom-iris</name>
    <hook_url>$iris</hook_url>
    <api_key>$key</api_key>
    <level>10</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
<!-- siem-installer:iris END -->
XML
    changed=1
  fi
  # MISP -> Wazuh: sync IOCs (IPs) into a CDB list every hour, on the master only
  # (the Wazuh cluster copies etc/lists from the master to the workers).
  if ((master)) && has_role_planned misp; then
    local misp mkey
    misp="$(kv_wait integration/misp_url 21600)"
    mkey="$(need_secret misp/api_key)"
    (umask 077; printf 'MISP_URL=%s
MISP_KEY=%s
' "$misp" "$mkey" >/etc/siem-misp-sync.env)
    install -m 750 /dev/stdin /usr/local/sbin/siem-misp-sync <<'SH'
#!/usr/bin/env bash
# siem-installer: pull IOC IPs (to_ids) from MISP into a CDB list for Wazuh
set -euo pipefail
. /etc/siem-misp-sync.env
out=/var/ossec/etc/lists/misp-ip
curl -fsS -k -H "Authorization: $MISP_KEY" -H 'Accept: application/json' -H 'Content-Type: application/json'   -d '{"returnFormat":"json","type":["ip-dst","ip-src"],"to_ids":1,"last":"90d"}'   "$MISP_URL/attributes/restSearch"   | /usr/bin/python3 -c 'import json,sys
d=json.load(sys.stdin); seen=set()
for a in d.get("response",{}).get("Attribute",[]):
    v=a["value"].split("|")[0]
    if v not in seen: seen.add(v); print("%s:misp-%s" % (v, a.get("event_id","")))' >"$out.new"
[ -s "$out.new" ] && mv "$out.new" "$out" && chown wazuh:wazuh "$out"
/var/ossec/bin/wazuh-control reload >/dev/null 2>&1 || systemctl restart wazuh-manager
SH
    echo '5 * * * * root /usr/local/sbin/siem-misp-sync' >/etc/cron.d/siem-misp-sync
    /usr/local/sbin/siem-misp-sync || warn "The first MISP sync failed, cron will retry"
  fi
  # Shuffle: Wazuh has a built-in "shuffle" integration; it needs the webhook URL of a workflow created by the operator
  if ((master)) && has_role_planned shuffle; then
    integration "Wazuh -> Shuffle (webhook)" wazuh-server shuffle manual \
      "Create a workflow with a Webhook trigger in Shuffle, then add <integration><name>shuffle</name><hook_url>URL</hook_url><level>10</level><alert_format>json</alert_format></integration> to ossec.conf on every manager"
  fi
  ((changed)) && svc_start wazuh-manager
  return 0
}

# ---------------------------------------------------------------- Wazuh 5
# Turn off the 4.x channel (1514) and enrollment port (1515): every agent this installer sets up is a Wazuh 5 agent,
# which enrolls with a token and connects over HTTPS 1517. The master mints one enrollment token per manager (agents
# spread over the managers, each agent dials one); the tokens live in the bootstrap server's vault, encrypted, for
# wazuh5_token_days (default 30), and install.sh --refresh on wazuh-1 mints new ones.
w5_set_legacy_off() {
  python3 "$SIEM_HOME/bundle/lib/wazuh5-conf.py" legacy-off "$W5_CONF"
  "$W5_HOME/bin/wazuh-manager-conf" validate >/dev/null || die "Wazuh 5 refused $W5_CONF"
}
w5_mint_tokens() {
  local days ip name tf
  days="$(plan_opt wazuh5_token_days)"; days="${days:-30}"
  tf="$(umask 077; mktemp)"
  while read -r _ name ip _; do
    "$W5_HOME/bin/wazuh-manager-authd" --create-enrollment-token --address "$ip" --ttl "${days}d" \
      --description "siem-installer $name" >"$tf" 2>/dev/null || { rm -f "$tf"; die "Could not create an enrollment token for $name ($ip)"; }
    [[ -s "$tf" ]] || { rm -f "$tf"; die "Empty enrollment token for $name"; }
    secret_put "wazuh/enrollment_token/$name" "$tf" || { rm -f "$tf"; die "Could not store the enrollment token of $name"; }
  done < <(peers wazuh-server)
  rm -f "$tf"
  kv_put wazuh/tokens_minted "$(date -u +%FT%TZ)"
  note "Enrollment tokens for every manager created, valid ${days} days (install.sh --refresh on wazuh-1 makes new ones)"
}
w5_enrollment() {
  w5_set_legacy_off
  svc_start wazuh-manager
  wait_port 1517 180 || die "The Wazuh 5 manager does not listen on 1517"
  if [[ "$(role_ordinal wazuh-server)" == 1 ]]; then
    local p
    while read -r _ p _ _; do kv_wait "wazuh/server/$p/installed" 14400 >/dev/null; done < <(peers wazuh-server)
    w5_mint_tokens
  fi
}
# The local Wazuh 5 agent of a manager machine: it monitors this machine and reads the queue spool
w5_local_agent() {
  local tok
  if ! pkg_installed wazuh-agent; then
    install -d -m 0755 /usr/share/keyrings
    curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] ${WAZUH_APT_REPO} stable main" >/etc/apt/sources.list.d/wazuh.list
    apt_update
    kv_wait wazuh/tokens_minted 14400 >/dev/null
    tok="$(secret_get "wazuh/enrollment_token/$(role_name wazuh-server)")" || die "No enrollment token for this manager"
    WAZUH_ENROLLMENT_TOKEN="$tok" WAZUH_AGENT_NAME="$(hostname -s)" apt_install "wazuh-agent=${WAZUH_AGENT_VERSION}"
    apt-mark hold wazuh-agent
  fi
  python3 "$SIEM_HOME/bundle/lib/wazuh5-conf.py" agent-batch "$OSSEC/etc/ossec.conf"
  svc_start wazuh-agent
}
# Search the Wazuh 5 indexer for an end-to-end test event (decoded as an SSH login failure, user name = nonce)
w5_indexer_has() {
  local ip pw body
  ip="$(peers wazuh-indexer | awk '$1==1{print $3}')"; pw="$(wazuh_pw admin)"
  body="$(python3 -c 'import json,sys;print(json.dumps({"query":{"term":{"user.name":"siem-e2e-"+sys.argv[1]}}}))' "$1")"
  curl -fsS -K - --cacert "$(wazuh_root_ca)" -H 'Content-Type: application/json' \
    "https://$ip:9200/wazuh-events-v5*/_count" -d "$body" <<<"user = \"admin:$pw\"" \
    | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d.get("count"));sys.exit(0 if d.get("count",0)>0 else 1)'
}
w5_api_token() {
  curl -fsS -k -K - -X POST "https://127.0.0.1:55000/security/user/authenticate?raw=true" \
    <<<"user = \"$(wazuh_api_user):$(wazuh_pw wazuh-wui)\""
}
w5_agent_connected() { grep -q "status='connected'" "$OSSEC/var/run/wazuh-agentd.state"; }
w5_legacy_off() { ! ss -Hltn | grep -qE ':(1514|1515) '; }
w5_cluster_nodes() { # w5_cluster_nodes N: the manager cluster has N nodes
  local t c
  t="$(w5_api_token)" || return 1
  c="$(curl -fsS -k -H "Authorization: Bearer $t" https://127.0.0.1:55000/cluster/nodes)" || return 1
  python3 -c 'import json,sys; sys.exit(0 if json.loads(sys.argv[1])["data"]["total_affected_items"]==int(sys.argv[2]) else 1)' "$c" "$1"
}
w5_role_health() {
  local n; n="$(planned_count wazuh-server)"
  hc_svc wazuh-manager
  hc_port 1517; hc_port 55000
  hc "Wazuh 4 agent ports 1514/1515 closed (Wazuh 5 agents use 1517)" w5_legacy_off
  hc "no syslog listener on 514" bash -c "! ss -Hltn | grep -q ':514 '"
  hc "Wazuh API login works (user $(wazuh_api_user))" w5_api_token
  hc "agent listener certificate issued by the Wazuh cluster CA" openssl verify -CAfile "$(wazuh_root_ca)" "$W5_ETC/certs/remoted.pem"
  hc_svc wazuh-agent
  hc "local agent connected to the manager" w5_agent_connected
  if consumes_queue; then
    hc_svc vector
    hc_http "queue consumer (Vector) healthy" http://127.0.0.1:8686/health
    hc "queue spool directory present and owned by vector" bash -c "[[ \$(stat -c %U $SPOOL) == vector ]]"
    hc "logcollector dropped no line of the queue spool" spool_drops_ok
    hc_svc siem-spool-pacer
    hc_port 5140
  fi
  if [[ "$(role_ordinal wazuh-server)" == 1 ]]; then
    hc "enrollment tokens in the vault for every manager" kv_get wazuh/tokens_minted
    e2e_flows
  fi
  if ((n > 1)); then hc "manager cluster has $n nodes" w5_cluster_nodes "$n"; fi
}

# ---------------------------------------------------------------- flow checks
alerts_has() { grep -q -- "$1" "$OSSEC/logs/alerts/alerts.json" 2>/dev/null; }
indexer_has() { # search a string in wazuh-alerts-* on the indexer
  local ip pw body
  ip="$(peers wazuh-indexer | awk '$1==1{print $3}')"; pw="$(wazuh_pw admin)"
  body="$(python3 -c 'import json,sys;print(json.dumps({"query":{"match_phrase":{"full_log":sys.argv[1]}}}))' "$1")"
  curl -fsS -k -u "admin:$pw" -H 'Content-Type: application/json' \
    "https://$ip:9200/wazuh-alerts-*/_search?size=1" -d "$body" \
    | python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(0 if d["hits"]["total"]["value"]>0 else 1)'
}
iris_has() {
  local iris key
  iris="$(kv_get integration/iris_url)"; key="$(need_secret dfir-iris/api_key)"
  curl -fsS -k -H "Authorization: Bearer $key" "$iris/alerts/filter?per_page=50&alert_title=SIEM" | grep -q -- "$1"
}
e2e_flows() {
  local k v src
  # Every source that registered a test nonce: e2e/<type>/<host> = nonce
  for k in $(cluster_json | python3 -c 'import json,sys
d=json.load(sys.stdin)
for n in d["nodes"]:
    for r in ("wazuh-agent","log-shipper","log-pipeline","sensor","k8s"):
        if r in n["roles"]: print(r + "/" + n["hostname"])'); do
    v="$(kv_get "e2e/$k" 2>/dev/null)" || continue
    src="${k%%/*}"
    if wazuh5; then
      hc_int "$src ${k#*/} -> Wazuh 5 manager -> indexer (event)" "$src" wazuh-indexer w5_indexer_has "$v"
      continue
    fi
    hc_int "$src ${k#*/} -> Wazuh manager (alert)" "$src" wazuh-server alerts_has "$v"
    hc_int "$src ${k#*/} -> Wazuh indexer (Filebeat)" wazuh-server wazuh-indexer indexer_has "$v"
    if has_role_planned dfir-iris; then
      hc_int "$src ${k#*/} -> DFIR-IRIS (alert)" wazuh-server dfir-iris iris_has "$v"
    fi
  done
  wazuh5 && return 0   # Wazuh 5: no CDB list and no installer rule for the decoys (manual integrations)
  if has_role_planned misp; then
    hc_int "MISP -> Wazuh CDB list (IOC)" misp wazuh-server grep -q '^198.51.100.77:' "$OSSEC/etc/lists/misp-ip"
  fi
  if has_role_planned opencanary; then
    local ip n; n="$(e2e_nonce)"
    for ip in $(peers opencanary | awk '{print $3}'); do
      # Try an FTP login on the decoy with a user name holding the nonce, then wait for the alert
      curl -s --max-time 5 "ftp://$ip/" --user "$n:x" >/dev/null 2>&1 || true
    done
    sleep 20
    hc_int "OpenCanary -> Wazuh (decoy alert)" opencanary wazuh-server alerts_has "$n"
  fi
}

api_token() {
  curl -fsS -k -u "wazuh-wui:$(wazuh_pw wazuh-wui)" -X POST \
    "https://127.0.0.1:55000/security/user/authenticate?raw=true"
}

# Wazuh drops events silently when the analysis queue is full; this reads its own counters
analysisd_drops_ok() {
  local f="$OSSEC/var/run/wazuh-analysisd.state"
  [[ -s "$f" ]] || { echo "no counters yet"; return 0; }
  awk -F"'" '/^events_received=/{r=$2} /^events_dropped=/{d=$2} END {printf "received %d, dropped %d\n", r, d; exit (r > 0 && d * 1000 > r) ? 1 : 0}' "$f"
}

# Upgrade from the one-file-per-day spool: stop the consumer, let logcollector finish the old files, then
# remove them (their lines are in the indexer by then). The backlog waits in Kafka meanwhile.
spool_drain_old() {
  compgen -G "$SPOOL/siem-2*.log" >/dev/null || return 0
  note "Finishing the old daily spool files before switching to one file"
  systemctl stop vector 2>/dev/null || true
  local f end=$((SECONDS + 900)) left
  while ((SECONDS < end)); do
    left=0
    for f in "$SPOOL"/siem-2*.log; do
      python3 - "$OSSEC/queue/logcollector/file_status.json" "$f" <<'PY' || left=1
import json, os, sys
try:
    files = json.load(open(sys.argv[1])).get("files", [])
except (OSError, ValueError):
    files = []
off = next((int(x.get("offset", 0)) for x in files if x.get("path") == sys.argv[2]), -1)
sys.exit(0 if off >= os.path.getsize(sys.argv[2]) else 1)
PY
    done
    ((left == 0)) && break
    sleep 10
  done
  ((left == 0)) || warn "logcollector had not finished the old spool files after 15 minutes; keeping them in $SPOOL"
  ((left == 0)) && rm -f "$SPOOL"/siem-2*.log
  return 0
}

# One spool file read in order: a day-named file would be switched at midnight while logcollector is still
# behind, and the end of the old file would never be read. siem-spool-pacer is its only writer: it appends at
# most manager_max_eps lines per second (logcollector itself has no rate limit) and empties the file once
# logcollector has read all of it.
spool_pacer_install() { # spool_pacer_install EPS
  local rot; rot="$(plan_opt spool_rotate_mb)"
  install -m 755 "$SIEM_HOME/bundle/lib/spool-pacer.py" /usr/local/sbin/siem-spool-pacer
  rm -f /etc/cron.daily/siem-queue-spool
  printf 'PACER_EPS=%s\nSPOOL_FILE=%s/siem-queue.log\nSPOOL_ROTATE_MB=%s\n' "$1" "$SPOOL" "${rot:-1024}" \
    >/etc/default/siem-spool-pacer
  chmod 644 /etc/default/siem-spool-pacer
  cat >/etc/systemd/system/siem-spool-pacer.service <<'UNIT'
[Unit]
Description=Write the Wazuh queue spool at the rate the manager can analyse (siem-installer)
Before=vector.service
After=network.target

[Service]
User=vector
Group=vector
SupplementaryGroups=wazuh
EnvironmentFile=/etc/default/siem-spool-pacer
ExecStart=/usr/bin/python3 /usr/local/sbin/siem-spool-pacer
Restart=always
RestartSec=2s
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 /etc/systemd/system/siem-spool-pacer.service
  svc_start siem-spool-pacer
  wait_port 5140 30 || die "siem-spool-pacer did not start"
}

spool_drops_ok() {
  python3 - "$OSSEC/var/run/wazuh-logcollector.state" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except (OSError, ValueError):
    sys.exit(0)   # state not written yet (first minute)
drops = sum(t.get("drops", 0) for f in d.get("global", {}).get("files", []) if "siem-queue" in f.get("location", "")
            for t in f.get("targets", []))
print(f"spool lines dropped by logcollector: {drops}")
sys.exit(1 if drops else 0)
PY
}
role_health() {
  if wazuh5; then w5_role_health; return; fi
  local n; n="$(planned_count wazuh-server)"
  hc_svc wazuh-manager
  hc_svc filebeat
  hc_port 1514; hc_port 1515; hc_port 55000
  if manager_syslog; then hc_port 514; else hc "no syslog listener on 514 (logs arrive through the queue)" bash -c "! ss -Hltn | grep -q ':514 '"; fi
  hc "Wazuh API login works (user wazuh-wui)" api_token
  hc "Filebeat can reach the indexer" filebeat test output
  hc "agent enrollment password enabled" grep -q '<use_password>yes</use_password>' "$OSSEC/etc/ossec.conf"
  hc "enrollment certificate issued by the cluster CA" openssl verify -CAfile "$SIEM_TLS/ca.crt" "$SIEM_TLS/node.crt"
  hc "analysis engine drops under 0.1% of events (add managers or lower manager_max_eps if not)" analysisd_drops_ok
  if consumes_queue; then
    hc_svc vector
    hc_http "queue consumer (Vector) healthy" http://127.0.0.1:8686/health
    hc "queue spool directory present and owned by vector" bash -c "[[ \$(stat -c %U $SPOOL) == vector ]]"
    hc "logcollector dropped no line of the queue spool" spool_drops_ok
    hc_svc siem-spool-pacer
    hc_port 5140
  fi
  if [[ "$(role_ordinal wazuh-server)" == 1 ]]; then e2e_flows; fi
  if ((n > 1)); then
    hc "manager cluster has $n nodes" bash -c "
      t=\$(curl -fsS -k -u 'wazuh-wui:$(wazuh_pw wazuh-wui)' -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true') || exit 1
      c=\$(curl -fsS -k -H \"Authorization: Bearer \$t\" https://127.0.0.1:55000/cluster/nodes) || exit 1
      python3 -c 'import json,sys; sys.exit(0 if json.loads(sys.argv[1])[\"data\"][\"total_affected_items\"]==$n else 1)' \"\$c\""
  fi
}
