#!/usr/bin/env bash
# Cloud and SaaS log sources pulled directly by the Wazuh manager's built-in modules: aws-s3 (CloudTrail, VPC Flow,
# GuardDuty, Config, WAF, ALB, S3 access, CloudWatch Logs, Inspector), azure-logs (Log Analytics, Graph, Storage),
# gcp-pubsub / gcp-bucket (Google Cloud and Google Workspace), office365, ms-graph (Defender XDR, Entra ID
# Protection) and github. No extra hop: the cloud keeps the data until the manager pulls it.
#
# Runs on the first Wazuh manager (wazuh-1) so every source is pulled once. Settings and credentials live only on
# this machine, in /etc/siem-installer/cloud-sources.ini (mode 0600). On the first run the file is created from a
# template with the sources chosen at export (--sources) enabled; fill it in and run the installer again with --force.
# shellcheck disable=SC2034
STEPS=(check template apply)
INI="$SIEM_ETC/cloud-sources.ini"
GEN="$SIEM_HOME/bundle/lib/cloud-sources.py"
OSSEC=/var/ossec

my_sources() { json_get "$SIEM_ETC/node.json" "','.join(x for x in d.get('sources', []) if not x.startswith(('syslog','http','kafka')))"; }

s_check() {
  cluster_wazuh5 && die "Cloud log sources use manager modules (wodles) that Wazuh 5 no longer runs: cloud-logs needs a Wazuh 4.14 cluster"
  [[ "$(role_ordinal wazuh-server)" == 1 ]] || die "cloud-logs must run on the first Wazuh manager (wazuh-1)"
  test -x "$OSSEC/bin/wazuh-control" || die "Wazuh manager not installed on this machine"
}

s_template() {
  if [[ ! -s "$INI" ]]; then
    (umask 077; python3 "$GEN" template --enable "$(my_sources)" >"$INI")
    note "Wrote $INI with the chosen sources enabled: $(my_sources)"
  fi
  chmod 600 "$INI"
}

s_apply() {
  local out errs
  out="$(mktemp)"
  if ! errs="$(python3 "$GEN" build "$INI" "$OSSEC" "$out" 2>&1)"; then
    rm -f "$out"
    report warn "Cloud sources need settings: ${errs//$'\n'/; }"
    die "Fill in $INI (enabled sources: $(python3 "$GEN" enabled "$INI")), then run the installer again with --force. Missing: $errs"
  fi
  cp -a "$OSSEC/etc/ossec.conf" "$OSSEC/etc/ossec.conf.siem-bak"
  sed -i '/<!-- siem-installer:cloud BEGIN -->/,/<!-- siem-installer:cloud END -->/d' "$OSSEC/etc/ossec.conf"
  if [[ -s "$out" ]]; then
    cat "$out" >>"$OSSEC/etc/ossec.conf"
    note "Cloud sources enabled on the manager: $(python3 "$GEN" enabled "$INI")"
  else
    note "No cloud source enabled yet; edit $INI and run again with --force when you want some"
  fi
  rm -f "$out"
  # Wazuh's own parser checks every module option before the restart; a bad value rolls the file back.
  if ! errs="$(conf_check 2>&1)"; then
    mv -f "$OSSEC/etc/ossec.conf.siem-bak" "$OSSEC/etc/ossec.conf"
    die "Wazuh refused the cloud settings, ossec.conf restored: $(grep -E 'ERROR|CRITICAL' <<<"$errs" | head -3)"
  fi
  rm -f "$OSSEC/etc/ossec.conf.siem-bak"
  "$OSSEC/bin/wazuh-control" restart >/dev/null 2>&1 || svc_start wazuh-manager
  publish_fact cloud_sources "$(python3 "$GEN" enabled "$INI" | tr ' ' ',' ) (settings in $INI on $(hostname -s))"
}

# Config test of the modules and the analysis engine (the binaries read etc/ relative to the install dir)
conf_check() { (cd "$OSSEC" && bin/wazuh-modulesd -t && bin/wazuh-analysisd -t); }

# Keys that the Wazuh modules put in the alert JSON, used to see whether a source has delivered data yet
source_key() {
  case "$1" in
    aws-*) echo '"aws":' ;; azure-*) echo '"azure' ;; gcp-*) echo '"gcp":' ;;
    office365) echo '"office365":' ;; ms-graph) echo '"ms-graph":' ;; github) echo '"github":' ;;
  esac
}

role_health() {
  local s key
  hc "manager configuration valid with cloud sources (wazuh-modulesd -t)" conf_check
  for s in $(python3 "$GEN" enabled "$INI" 2>/dev/null); do
    key="$(source_key "$s")"
    if grep -q -- "$key" "$OSSEC/logs/alerts/alerts.json" 2>/dev/null; then
      integration "$s -> Wazuh manager" cloud-logs wazuh-server verified "events from $s seen in the alerts"
    else
      integration "$s -> Wazuh manager" cloud-logs wazuh-server manual \
        "configured on the manager; no $s event seen yet. Check the cloud side (sink, subscription, permissions) and $OSSEC/logs/ossec.log"
    fi
  done
}
