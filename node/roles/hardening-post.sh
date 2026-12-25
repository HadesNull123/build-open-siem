#!/usr/bin/env bash
# Post-install hardening: tighten permissions of each component's configuration, certificates and secrets (every service
# runs as its own system user and only that user can read its files), check for world-writable files, re-run Lynis.
# shellcheck disable=SC2034
STEPS=(permissions world_writable exposure lynis_after)
HB="$SIEM_STATE/hardening"

perm() { # perm MODE OWNER PATH... (paths that do not exist are skipped)
  local mode="$1" owner="$2" p; shift 2
  for p in "$@"; do
    [[ -e "$p" ]] || continue
    chown "$owner" "$p"; chmod "$mode" "$p"
    echo "$mode $owner $p"
  done
}

s_permissions() {
  perm 700 root:root "$SIEM_ETC" "$SIEM_STATE" "$SIEM_TLS"
  perm 600 root:root "$SIEM_ETC/node.json" "$SIEM_ETC/inventory.json" "$SIEM_TLS/node.key"
  perm 750 root:kafka /etc/kafka; perm 700 kafka:kafka /etc/kafka/ssl /var/lib/kafka
  perm 600 kafka:kafka /etc/kafka/server.properties /etc/kafka/client-ssl.properties
  perm 750 root:openbao /etc/openbao; perm 640 root:openbao /etc/openbao/openbao.hcl
  perm 700 openbao:openbao /opt/openbao/data
  perm 750 root:vector /etc/vector; perm 640 root:vector /etc/vector/vector.yaml
  perm 600 root:root /etc/default/vector /etc/default/vector.s3 /etc/siem-prowler.env /etc/warpgate.yaml
  perm 700 root:root /etc/velociraptor; perm 600 root:root /etc/velociraptor/server.config.yaml
  # Wazuh 4 only: a Wazuh 5 agent writes its trust anchor and keys in /var/ossec/etc itself (owner wazuh)
  if ! cluster_wazuh5; then
    perm 750 root:wazuh /var/ossec/etc; perm 640 root:wazuh /var/ossec/etc/authd.pass /var/ossec/etc/ossec.conf
  fi
  perm 700 root:root "$SIEM_HOME/wazuh"; perm 600 root:root "$SIEM_HOME/wazuh/wazuh-install-files.tar"
  local d
  for d in /opt/siem/*; do
    [[ -d "$d" ]] || continue
    perm 750 root:root "$d"
    perm 600 root:root "$d/.env"
  done
  report ok "Tightened permissions of configuration files, certificates and secrets (least privilege)"
}

s_world_writable() {
  local ww
  ww="$(find /etc /opt /usr/local -xdev -type f -perm -0002 2>/dev/null | head -50)"
  if [[ -n "$ww" ]]; then
    echo "$ww" | xargs -r chmod o-w
    report warn "Removed world write permission (o-w) from: $(echo "$ww" | tr '\n' ' ')"
  fi
}

# Exposure check: every TCP port that listens on a non-loopback address should belong to a planned role
# (or SSH, node_exporter, the Vector metrics). Anything else is reported, so an unused service is noticed.
s_exposure() {
  local allowed extra
  allowed=" 22 9100 9598 $(json_get "$SIEM_ETC/node.json" "' '.join(str(x) for x in d.get('open_ports',[]))") $(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | paste -sd' ') "
  extra="$(ss -Hltn 2>/dev/null | awk '{print $4}' | grep -Ev '^(127\.|\[::1\]|::1)' | sed 's/.*://' | sort -un |
    while read -r p; do [[ "$allowed" == *" $p "* ]] || printf '%s ' "$p"; done)"
  # Ports that Docker publishes have no listener when userland-proxy is off: read them from Docker itself
  if command -v docker >/dev/null 2>&1; then
    local dp
    dp="$(docker ps --format '{{.Ports}}' 2>/dev/null | tr ',' '\n' | grep -oE '(0\.0\.0\.0|\[::\]|:::?):[0-9]+->' \
      | grep -oE '[0-9]+->' | tr -d '>-' | sort -un | while read -r p; do [[ "$allowed" == *" $p "* || " $extra " == *" $p "* ]] || printf '%s ' "$p"; done)"
    extra="${extra}${dp}"
  fi
  echo "${extra:-none}" >"$HB/unexpected-ports.txt"
  if [[ -n "$extra" ]]; then
    report warn "Ports listening on the network that no planned role uses: $extra(see ss -ltnp; stop the service or firewall it)"
  else
    echo "Only planned ports listen on the network"
  fi
}

s_lynis_after() {
  local before after
  before="$(cat "$HB/lynis-before" 2>/dev/null || echo '?')"
  after="$(lynis audit system --quick --no-colors 2>/dev/null | awk -F'[: ]+' '/Hardening index/{print $4; exit}')"
  echo "${after:-?}" >"$HB/lynis-after"
  note "Lynis score: before ${before}, after ${after:-?} (out of 100)"
  kv_put "hardening/$(hostname -s)/lynis_after" "${after:-?}"
  publish_fact hardening "CIS L$(json_get "$SIEM_ETC/node.json" "d.get('hardening',{}).get('level',1)"), Lynis ${before} -> ${after:-?}, details in $HB/controls.tsv"
  # Send the table of applied/skipped CIS items to the bootstrap server
  if [[ -f "$HB/controls.tsv" ]]; then
    report info "CIS items:"$'\n'"$(cat "$HB/controls.tsv")"
  fi
}

role_health() {
  hc "installer configuration directory readable by root only" bash -c "[ \"\$(stat -c %a '$SIEM_ETC')\" = 700 ]"
  hc "no world-writable files left in /etc, /opt" \
    bash -c '[ -z "$(find /etc /opt -xdev -type f -perm -0002 2>/dev/null | head -1)" ]'
  hc "Lynis measured after hardening" test -s "$HB/lynis-after"
}
