#!/usr/bin/env bash
# Wazuh indexer (an OpenSearch fork). Installed with the official Wazuh installer.
# shellcheck disable=SC2034,SC2046
# shellcheck source=../lib/wazuh.sh
source "$SIEM_HOME/bundle/lib/wazuh.sh"
STEPS=(prepare install start_cluster policies snapshots anomaly_detection)
# Re-run by install.sh --refresh (one indexer at a time: the step restarts the indexer when its S3 endpoint changes)
REFRESH_STEPS=(snapshots)

s_prepare() { wazuh_prepare; }

s_install() {
  local name; name="$(role_name wazuh-indexer)"
  if pkg_installed wazuh-indexer && svc_active wazuh-indexer; then
    echo "wazuh-indexer is installed and running"
  else
    local extra=()
    pkg_installed wazuh-indexer && extra+=(-o)   # previous install was interrupted: overwrite
    (cd "$W_DIR" && bash wazuh-install.sh --wazuh-indexer "$name" $(wazuh_flags) "${extra[@]}")
  fi
  if wazuh5; then w5_setup_files; svc_start wazuh-indexer; wait_port 9200 300; fi
  set_heap
  kv_put "wazuh/indexer/$name/installed" "$(date -u +%FT%TZ)"
}

# Wazuh 5: templates and retention come from the setup plugin's files, the same on every indexer (lib/wazuh5-setup.py)
W5_SETUP=/etc/wazuh-indexer/wazuh-indexer-setup
w5_setup_files() {
  local days n shards
  days="$(plan_opt hot_retention_days)"; days="${days:-90}"
  n="$(planned_count wazuh-indexer)"; shards=$(( (n + 1) / 2 )); (( shards < 1 )) && shards=1
  [[ -d "$W5_SETUP" ]] || die "$W5_SETUP is missing: this Wazuh indexer has no setup plugin configuration"
  python3 "$SIEM_HOME/bundle/lib/wazuh5-setup.py" "$W5_SETUP" "$days" "$shards"
  chown -R root:wazuh-indexer "$W5_SETUP" 2>/dev/null || true
  chmod 640 "$W5_SETUP"/*.yml "$W5_SETUP"/*.json
  note "Wazuh 5 retention: events and findings kept ${days} days after their daily index rolls over, ${shards} primary shard(s)"
}

# Wazuh 5 drops by default every event that no enabled integration decodes ("unclassified"). Lines from the queue
# can come from any device, so the installer keeps them: they are indexed in wazuh-events-v5-unclassified.
w5_keep_unclassified() {
  local end=$((SECONDS + 900)) out=""
  while ((SECONDS < end)); do
    out="$(idx_api PUT /_plugins/_content_manager/policy/standard \
      '{"resource":{"enabled":true,"index_unclassified_events":true,"index_discarded_events":false}}' 2>&1)" \
      && grep -q '"status":200' <<<"$out" && return 0
    sleep 20   # the content manager loads its content after the cluster starts
  done
  die "Could not set index_unclassified_events on the Wazuh 5 standard policy: $out"
}
w5_retention_ok() {
  idx_api GET /_plugins/_ism/policies/stream-events-policy \
    | python3 -c 'import json,sys
p=json.load(sys.stdin)["policy"]
t=[c for s in p["states"] for x in s.get("transitions",[]) for c in [x.get("conditions",{})]]
sys.exit(0 if {"min_rollover_age": sys.argv[1] + "d"} in t else 1)' "$(plan_opt hot_retention_days)"
}

# JVM heap: half of the RAM, at most 31 GB (above about 32 GB the JVM loses compressed object pointers), at least 1 GB
set_heap() {
  local mem heap f=/etc/wazuh-indexer/jvm.options.d/siem-heap.options
  mem=$(awk '/MemTotal/{print int($2/1024/1024)}' /proc/meminfo)
  heap=$(( mem / 2 )); ((heap > 31)) && heap=31; ((heap < 1)) && heap=1
  if [[ "$(cat "$f" 2>/dev/null)" != "-Xms${heap}g"$'\n'"-Xmx${heap}g" ]]; then
    install -d /etc/wazuh-indexer/jvm.options.d
    printf -- '-Xms%sg\n-Xmx%sg\n' "$heap" "$heap" >"$f"
    chown root:wazuh-indexer "$f" 2>/dev/null || true; chmod 640 "$f"
    note "Indexer JVM heap set to ${heap} GB (RAM ${mem} GB)"
    svc_start wazuh-indexer; wait_port 9200 300
  fi
  set_memlock
}

# Lock the heap in RAM (Wazuh/OpenSearch production setting): the JVM never swaps, which keeps GC pauses short
set_memlock() {
  local y=/etc/wazuh-indexer/opensearch.yml d=/etc/systemd/system/wazuh-indexer.service.d
  grep -q '^bootstrap.memory_lock: true' "$y" && [[ -f "$d/20-siem-memlock.conf" ]] && return 0
  sed -i '/^bootstrap.memory_lock:/d' "$y"; echo 'bootstrap.memory_lock: true' >>"$y"
  mkdir -p "$d"; printf '[Service]\nLimitMEMLOCK=infinity\n' >"$d/20-siem-memlock.conf"
  svc_start wazuh-indexer; wait_port 9200 300
}

# idx_api METHOD PATH [JSON]: call the indexer REST API as admin; the password is passed to curl on stdin
idx_api() {
  local body="${3:-}"
  curl -fsS -K - --cacert "$(wazuh_root_ca)" -X "$1" -H 'Content-Type: application/json' \
    ${body:+--data-binary "$body"} "https://$(my_ip):9200$2" <<<"user = \"admin:$(wazuh_pw admin)\""
}

s_start_cluster() {
  if [[ "$(role_ordinal wazuh-indexer)" != 1 ]]; then
    echo "Only indexer-1 initialises the cluster security"; return 0
  fi
  if kv_get wazuh/cluster_started >/dev/null 2>&1; then echo "Cluster already initialised"; return 0; fi
  local n p
  n="$(planned_count wazuh-indexer)"
  note "Waiting for $n indexers to finish installing before initialising the cluster"
  while read -r _ p _ _; do kv_wait "wazuh/indexer/$p/installed" 14400 >/dev/null; done < <(peers wazuh-indexer)
  (cd "$W_DIR" && bash wazuh-install.sh --start-cluster $(wazuh_flags))
  kv_put wazuh/cluster_started "$(date -u +%FT%TZ)"
  publish_fact wazuh_indexer_url "https://$(my_ip):9200"
}

# Retention and replicas, set once by indexer-1:
#   ISM policy siem-retention deletes wazuh-alerts-* and wazuh-archives-* after hot_retention_days (default 90);
#   the raw archive in object storage keeps logs longer. Index template siem-replicas sets 1 replica when the
#   cluster has 2 or more indexers (the cluster survives the loss of one node), 0 on a single node.
s_policies() {
  [[ "$(role_ordinal wazuh-indexer)" == 1 ]] || { echo "Policies are set by indexer-1"; return 0; }
  if wazuh5; then
    # Wazuh 5: templates and retention come from the setup files (w5_setup_files); only the event policy is set here
    w5_keep_unclassified
    note "Wazuh 5: events that no integration decodes are kept (wazuh-events-v5-unclassified)"
    return 0
  fi
  local days n rep
  days="$(plan_opt hot_retention_days)"; days="${days:-90}"
  n="$(planned_count wazuh-indexer)"; rep=$(( n >= 2 ? 1 : 0 ))
  # Spread the daily alert and archive indices over the data nodes: primaries x 2 copies ~ number of indexers
  # (Wazuh's own template uses 3 primaries, which leaves most of a 9-node cluster idle during ingest).
  local shards=$(( (n + 1) / 2 )); (( shards < 3 )) && shards=3
  idx_api PUT /_template/siem-replicas "{\"index_patterns\":[\"wazuh-alerts-*\",\"wazuh-archives-*\",\"wazuh-monitoring-*\",\"wazuh-statistics-*\"],\"order\":10,\"settings\":{\"index.number_of_replicas\":$rep}}" >/dev/null
  idx_api PUT /_template/siem-shards "{\"index_patterns\":[\"wazuh-alerts-*\",\"wazuh-archives-*\"],\"order\":11,\"settings\":{\"index.number_of_shards\":$shards,\"index.refresh_interval\":\"5s\"}}" >/dev/null
  local policy="{\"policy\":{\"description\":\"siem-installer: delete alert and archive indices after ${days} days\",\"default_state\":\"hot\",\"states\":[{\"name\":\"hot\",\"actions\":[],\"transitions\":[{\"state_name\":\"delete\",\"conditions\":{\"min_index_age\":\"${days}d\"}}]},{\"name\":\"delete\",\"actions\":[{\"delete\":{}}],\"transitions\":[]}],\"ism_template\":[{\"index_patterns\":[\"wazuh-alerts-*\",\"wazuh-archives-*\"],\"priority\":100}]}}"
  if idx_api GET /_plugins/_ism/policies/siem-retention >/dev/null 2>&1; then
    echo "ISM policy siem-retention already exists"
  else
    idx_api PUT /_plugins/_ism/policies/siem-retention "$policy" >/dev/null
  fi
  note "Indexer: ${shards} primary shard(s) and ${rep} replica(s) per daily index, alerts kept ${days} days (ISM policy siem-retention)"
}

# Daily snapshots. Target, in this order:
#   1. S3 given at install on indexer-1 (SIEM_SNAPSHOT_S3_BUCKET, _ENDPOINT, _KEY, _SECRET), e.g. a cloud bucket
#   2. the cluster's own SeaweedFS (object-store role), bucket siem-snapshots (versioned) - the default
#   3. a shared directory (plan option snapshot_fs_path, e.g. an NFS mount present on every indexer):
#      works anywhere but is not delete-proof
#   4. none: a warning on the dashboard and in the report
# indexer-1 registers the repository and the snapshot management policy (daily 01:00 UTC, keeps
# snapshot_retention_days, at least 3).
s_snapshots() {
  local envf=/etc/wazuh-indexer/siem-snapshot.env bin=/usr/share/wazuh-indexer/bin changed=0 kind="" fsdir
  fsdir="$(plan_opt snapshot_fs_path)"
  if [[ -n "${SIEM_SNAPSHOT_S3_BUCKET:-}" ]]; then
    printf 'BUCKET=%q\nENDPOINT=%q\nKEY=%q\nSECRET=%q\n' "$SIEM_SNAPSHOT_S3_BUCKET" "${SIEM_SNAPSHOT_S3_ENDPOINT:-}" \
      "${SIEM_SNAPSHOT_S3_KEY:-}" "${SIEM_SNAPSHOT_S3_SECRET:-}" >/tmp/snap.env
    secret_put wazuh/snapshot_s3.env /tmp/snap.env 2>/dev/null || true; rm -f /tmp/snap.env
  fi
  if (umask 077; secret_get wazuh/snapshot_s3.env >"$envf" 2>/dev/null) && [[ -s "$envf" ]]; then
    kind=s3
  elif [[ "$(planned_count object-store)" != 0 ]]; then
    note "Waiting for the object storage (object-store nodes) to create its buckets"
    kv_wait object-store/endpoint 21600 >/dev/null || die "The object storage never became ready"
    # through the local S3 balancer, so snapshots keep working when one SeaweedFS machine fails
    local ep; ep="$(s3_lb_setup)"
    (umask 077; printf 'BUCKET=siem-snapshots\nENDPOINT=%q\nKEY=%q\nSECRET=%q\n' "$ep" \
      "$(need_secret object-store/s3_access_key)" "$(need_secret object-store/s3_secret_key)" >"$envf")
    kind=s3
    # trust the cluster CA for the SeaweedFS HTTPS endpoint
    local jdk=/usr/share/wazuh-indexer/jdk
    if ! "$jdk/bin/keytool" -list -cacerts -storepass changeit -alias siem-cluster-ca >/dev/null 2>&1; then
      "$jdk/bin/keytool" -importcert -noprompt -cacerts -storepass changeit -alias siem-cluster-ca -file "$SIEM_TLS/ca.crt"
      changed=1
    fi
  else
    rm -f "$envf"
    if [[ -n "$fsdir" ]]; then
      kind=fs
    else
      report warn "No snapshot target: add the object-store role (SeaweedFS), give SIEM_SNAPSHOT_S3_* or set snapshot_fs_path"
      publish_fact indexer_snapshots "NONE: no object storage or shared directory configured (indexer data is not backed up)"
      return 0
    fi
  fi
  if [[ "$kind" == s3 ]]; then
    # shellcheck source=/dev/null
    . "$envf"
    if ! "$bin/opensearch-plugin" list | grep -q '^repository-s3$'; then
      # Core plugins are not on Maven Central: install by name (artifacts.opensearch.org, same version as the
      # OpenSearch inside the Wazuh indexer), or from the explicit release URL.
      local ver; ver="$(ls /usr/share/wazuh-indexer/lib/ | sed -n 's/^opensearch-\([0-9.]*\)\.jar$/\1/p' | head -1)"
      "$bin/opensearch-plugin" install --batch repository-s3 \
        || "$bin/opensearch-plugin" install --batch \
             "https://artifacts.opensearch.org/releases/plugins/repository-s3/${ver}/repository-s3-${ver}.zip"
      changed=1
    fi
    printf '%s' "$KEY" | "$bin/opensearch-keystore" add --stdin --force s3.client.default.access_key
    printf '%s' "$SECRET" | "$bin/opensearch-keystore" add --stdin --force s3.client.default.secret_key
    if [[ -n "$ENDPOINT" ]] && ! grep -qx "s3.client.default.endpoint: ${ENDPOINT#*://}" /etc/wazuh-indexer/opensearch.yml; then
      # first time, or the endpoint moved (0.3.0 and older pointed at one SeaweedFS machine)
      sed -i '/^s3\.client\.default\.\(endpoint\|protocol\|path_style_access\):/d' /etc/wazuh-indexer/opensearch.yml
      printf 's3.client.default.endpoint: %s\ns3.client.default.protocol: %s\ns3.client.default.path_style_access: true\n' \
        "${ENDPOINT#*://}" "$([[ "$ENDPOINT" == http://* ]] && echo http || echo https)" >>/etc/wazuh-indexer/opensearch.yml
      changed=1
    fi
  else
    [[ -d "$fsdir" ]] || die "snapshot_fs_path $fsdir does not exist on this indexer (mount the shared directory first)"
    chown wazuh-indexer:wazuh-indexer "$fsdir" 2>/dev/null || true
    if ! grep -q '^path.repo' /etc/wazuh-indexer/opensearch.yml; then
      printf 'path.repo: ["%s"]\n' "$fsdir" >>/etc/wazuh-indexer/opensearch.yml; changed=1
    fi
    report warn "Snapshots go to the shared directory $fsdir: it works on any VM but is not delete-proof; prefer the object-store role"
  fi
  ((changed)) && { svc_start wazuh-indexer; wait_port 9200 300; }
  kv_put "wazuh/indexer/$(role_name wazuh-indexer)/s3ready" 1
  [[ "$(role_ordinal wazuh-indexer)" == 1 ]] || return 0
  local p days repo
  while read -r _ p _ _; do kv_wait "wazuh/indexer/$p/s3ready" 7200 >/dev/null; done < <(peers wazuh-indexer)
  days="$(plan_opt snapshot_retention_days)"; days="${days:-30}"
  if [[ "$kind" == s3 ]]; then
    repo="{\"type\":\"s3\",\"settings\":{\"bucket\":\"$BUCKET\",\"base_path\":\"wazuh-indexer\"}}"
  else
    repo="{\"type\":\"fs\",\"settings\":{\"location\":\"$fsdir\"}}"
  fi
  idx_api PUT /_snapshot/siem-s3 "$repo" >/dev/null
  idx_api GET /_plugins/_sm/policies/siem-daily >/dev/null 2>&1 || idx_api POST /_plugins/_sm/policies/siem-daily \
    "{\"description\":\"siem-installer daily snapshots\",\"creation\":{\"schedule\":{\"cron\":{\"expression\":\"0 1 * * *\",\"timezone\":\"UTC\"}}},\"deletion\":{\"schedule\":{\"cron\":{\"expression\":\"0 2 * * *\",\"timezone\":\"UTC\"}},\"condition\":{\"max_age\":\"${days}d\",\"min_count\":3}},\"snapshot_config\":{\"repository\":\"siem-s3\",\"indices\":\"wazuh-*\"}}" >/dev/null
  if [[ "$kind" == s3 ]]; then
    publish_fact indexer_snapshots "daily 01:00 UTC to s3://$BUCKET/wazuh-indexer at ${ENDPOINT:-the default endpoint}, kept ${days} days"
  else
    publish_fact indexer_snapshots "daily 01:00 UTC to $fsdir (shared directory, not delete-proof), kept ${days} days"
  fi
}

disk_ok() { # every data path of this indexer below the alert threshold
  local max; max="$(plan_opt disk_alert_percent)"; max="${max:-75}"
  df -P /var/lib/wazuh-indexer | awk -v m="$max" 'NR==2 {gsub("%","",$5); print "used " $5 "%"; exit ($5 < m ? 0 : 1)}'
}

# OpenSearch Anomaly Detection (Apache 2.0, optional, experimental): enable with the plan option
# "opensearch_anomaly_detection": true. The plugin must match the OpenSearch version inside the Wazuh indexer.
s_anomaly_detection() {
  [[ "$(plan_opt opensearch_anomaly_detection)" == True ]] || { echo "Not enabled (optional)"; return 0; }
  local bin=/usr/share/wazuh-indexer/bin/opensearch-plugin ver p changed=0
  ver="$(ls /usr/share/wazuh-indexer/lib/ | sed -n 's/^opensearch-\([0-9.]*\)\.jar$/\1/p' | head -1)"
  [[ -n "$ver" ]] || die "Could not read the OpenSearch version"
  # Wazuh indexer 4.14 already bundles both plugins; install them only if a build lacks them.
  for p in opensearch-job-scheduler opensearch-anomaly-detection; do
    "$bin" list | grep -q "^$p$" && continue
    "$bin" install --batch "org.opensearch.plugin:$p:${ver}.0"; changed=1
  done
  ((changed)) || { echo "Anomaly Detection is bundled with this Wazuh indexer"; return 0; }
  svc_start wazuh-indexer
  wait_port 9200 300
}

memlock_ok() { idx_api GET '/_nodes/_local/process?filter_path=**.mlockall' | grep -q '"mlockall":true'; }
role_health() {
  local n pw ca
  n="$(planned_count wazuh-indexer)"
  hc_svc wazuh-indexer
  hc_port 9200
  hc "heap locked in RAM (bootstrap.memory_lock)" memlock_ok
  if ! kv_get wazuh/cluster_started >/dev/null 2>&1; then
    hc "indexer cluster initialised (indexer-1 runs --start-cluster)" false
    return
  fi
  pw="$(wazuh_pw admin)"; ca="$(wazuh_root_ca)"
  if [[ "$(plan_opt opensearch_anomaly_detection)" == True ]]; then
    hc "Anomaly Detection plugin loaded" bash -c "/usr/share/wazuh-indexer/bin/opensearch-plugin list | grep -q anomaly-detection"
  fi
  hc "disk of /var/lib/wazuh-indexer below $(plan_opt disk_alert_percent)%" disk_ok
  if wazuh5; then
    hc "Wazuh 5 events kept $(plan_opt hot_retention_days) days after rollover (stream-events-policy)" w5_retention_ok
  elif [[ "$(role_ordinal wazuh-indexer)" == 1 ]]; then
    hc "ISM retention policy siem-retention present" idx_api GET /_plugins/_ism/policies/siem-retention
  fi
  hc "indexer cluster green with $n nodes" bash -c "
    out=\$(curl -fsS --cacert '$ca' -u 'admin:$pw' 'https://$(my_ip):9200/_cluster/health') || exit 1
    echo \"\$out\"
    python3 -c 'import json,sys; d=json.loads(sys.argv[1]); sys.exit(0 if d[\"status\"]==\"green\" and d[\"number_of_nodes\"]==$n else 1)' \"\$out\""
}
