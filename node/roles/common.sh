#!/usr/bin/env bash
# Role "common": runs on every machine before the other roles.
# shellcheck disable=SC2034
STEPS=(packages chrony node_exporter)

s_packages() {
  apt_update
  apt_install curl ca-certificates gnupg python3 python3-venv iproute2 tar openssl git psmisc chrony prometheus-node-exporter
}

s_chrony() {
  local servers
  servers="$(json_get "$SIEM_ETC/node.json" "' '.join(d['options'].get('ntp_servers') or [])")"
  if [[ -n "$servers" ]]; then
    mkdir -p /etc/chrony/sources.d
    : >/etc/chrony/sources.d/siem.sources
    for s in $servers; do echo "server $s iburst" >>/etc/chrony/sources.d/siem.sources; done
    # Internal NTP only: disable the default pool lines
    sed -i 's/^\(pool .*\)$/# siem-installer: \1/' /etc/chrony/chrony.conf
    grep -q '^sourcedir /etc/chrony/sources.d' /etc/chrony/chrony.conf \
      || echo 'sourcedir /etc/chrony/sources.d' >>/etc/chrony/chrony.conf
  fi
  if ! has_systemd; then
    # Test container: the system clock cannot be changed, run chronyd in measure-only mode (-x) in the foreground
    echo 'DAEMON_OPTS="-F 1 -x -n"' >/etc/default/chrony
  fi
  svc_start chrony
}

s_node_exporter() {
  # Lets Prometheus (monitoring role) collect CPU, RAM and disk metrics from every machine
  svc_start prometheus-node-exporter
  wait_port 9100 60
}

role_health() {
  hc_svc chrony
  hc_svc prometheus-node-exporter
  local tracking synced offset
  tracking="$(chronyc tracking 2>&1 || true)"
  synced=0
  grep -q 'Leap status *: Normal' <<<"$tracking" && synced=1
  offset="$(awk '/^System time/{print $4}' <<<"$tracking")"
  if ((synced)) && awk -v o="${offset:-9}" 'BEGIN{exit !(o<1)}'; then
    hc "time synchronised, offset < 1 second (offset ${offset}s)" true
  elif [[ "$(plan_opt test_mode)" == True ]]; then
    hc "time sync (test_mode: the test machine cannot reach NTP, only checks that chronyd runs)" svc_active chrony
  else
    hc "time synchronised, offset < 1 second" bash -c "echo 'not synchronised: $(grep -E "Leap|System time" <<<"$tracking" | tr '\n' ' ')'; false"
  fi
}
