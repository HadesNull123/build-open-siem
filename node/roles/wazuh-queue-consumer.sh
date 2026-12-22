#!/usr/bin/env bash
# Queue consumer for an existing Wazuh manager (brownfield). Run it on each of your own managers: it installs
# Vector, reads the Kafka topic (the cluster's brokers or your existing Kafka) into a daily spool file, and adds
# one <localfile> block and logcollector.max_lines to ossec.conf, exactly like the managers this cluster
# installs. Nothing else in your Wazuh configuration changes.
# shellcheck disable=SC2034
# shellcheck source=wazuh-server.sh
source "$SIEM_HOME/bundle/roles/wazuh-server.sh"
STEPS=(check queue_consumer)

s_check() {
  [[ -x "$OSSEC/bin/wazuh-control" ]] || die "No Wazuh manager on this machine ($OSSEC/bin/wazuh-control missing)"
  queue_planned || die "The cluster has no Kafka queue to read"
  "$OSSEC/bin/wazuh-control" info | grep -q 'WAZUH_TYPE="server"' || die "This Wazuh install is not a manager"
}
# Every existing manager reads the queue (no master exception: the cluster does not know their roles)
consumes_queue() { queue_planned && [[ "$(plan_opt log_path)" != direct ]]; }

role_health() {
  hc_svc vector
  hc_http "queue consumer (Vector) reports healthy" http://127.0.0.1:8686/health
  hc "spool directory readable by Wazuh" test -d "$SPOOL" -a -r "$SPOOL"
  hc "logcollector reads the queue spool" grep -q 'siem-installer: queue spool' "$OSSEC/etc/ossec.conf"
}
