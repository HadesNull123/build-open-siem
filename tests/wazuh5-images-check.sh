#!/usr/bin/env bash
# Wazuh 5 path of Build Open SIEM against the official images (wazuh/wazuh-indexer, wazuh-manager, wazuh-agent
# 5.0.0 from Docker Hub; packages.wazuh.com is not needed). Uses the installer's own helpers and command lines:
#   1. indexer: lib/wazuh5-setup.py (retention, shards) is read by the setup plugin; the standard policy keeps
#      events that no integration decodes (index_unclassified_events), as the wazuh-indexer role sets it,
#   2. manager: lib/wazuh5-conf.py legacy-off is valid and closes 1514/1515, 1517 listens; an enrollment token is
#      minted the way the wazuh-server role does it (token alone on stdout),
#   3. agent: enrolls with that token over 1517, refuses a tampered token; the local agent set up like the role
#      (spool <localfile>, logcollector.queue_size, <agent><batch>) reads the queue spool,
#   4. flow: the end-to-end line of a Wazuh 5 cluster (lib/common.sh e2e_msg) is found by user.name, as the
#      health check searches it; a line no integration decodes is indexed too,
#   5. load: 20,000 lines at 4,000 lines/s all indexed; 10,000 lines while the indexer is paused 60 s all indexed;
#      a manager restart during 40,000 lines is measured and reported (Wazuh 5 loses what the manager held).
# Only generated, throw-away passwords and certificates are used (in a temporary directory, removed at the end).
# Needs Docker, openssl, curl, and the wazuh-installation-assistant v5.0.0 source (downloaded from codeload.github.com
# unless WAZUH5_ASSISTANT_SRC points at a checkout) for its certificate tool. Usage: tests/wazuh5-images-check.sh
set -u   # no pipefail: "cmd | grep -q" would fail on SIGPIPE when grep stops early
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="${WAZUH5_VERSION:-5.0.0}"
WORK="$(mktemp -d /tmp/bos-w5.XXXXXX)"
IDX=bos-w5-idx-$$; MGR=bos-w5-mgr-$$; AG=bos-w5-ag-$$; BAD=bos-w5-bad-$$
PASS=0; FAIL=0
pass() { printf '  PASS  %s\n' "$*"; PASS=$((PASS + 1)); }
fail() { printf '  FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
measure() { printf '  MEASURE  %s\n' "$*"; }
cleanup() { [[ -n "${KEEP:-}" ]] && return 0; docker rm -f "$AG" "$BAD" "$MGR" "$IDX" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
die() { echo "ERROR: $*" >&2; exit 1; }
# put_back CONTAINER FILE PATH: copy FILE into the container and keep the owner and mode PATH had (docker cp makes
# files root-owned, and Wazuh then cannot read its configuration)
put_back() {
  local own; own="$(docker exec "$1" stat -c '%U:%G %a' "$3")"
  docker cp "$2" "$1:$3" >/dev/null && docker exec -u 0 "$1" sh -c "chown ${own% *} '$3' && chmod ${own#* } '$3'"
}

echo "== certificates and passwords (Wazuh $VER certificate tool, throw-away)"
SRC="${WAZUH5_ASSISTANT_SRC:-}"
if [[ -z "$SRC" ]]; then
  SRC="$WORK/assistant"; mkdir -p "$SRC"
  curl -fsS "https://codeload.github.com/wazuh/wazuh-installation-assistant/tar.gz/refs/tags/v$VER" | tar xz -C "$SRC" --strip-components=1 \
    || die "could not download the installation assistant source"
fi
(cd "$SRC" && bash builder.sh -c >/dev/null 2>&1) || die "builder.sh -c failed"
mkdir -p "$WORK/c" && cp "$SRC/wazuh-certs-tool.sh" "$WORK/c/"
cat >"$WORK/c/config.yml" <<'YAML'
nodes:
  indexer:
    - name: indexer-1
      ip: "127.0.0.1"
  manager:
    - name: wazuh-1
      ip: "127.0.0.1"
  dashboard:
    - name: dashboard-1
      ip: "127.0.0.1"
YAML
(cd "$WORK/c" && bash wazuh-certs-tool.sh -A >/dev/null 2>&1) || die "certificate tool failed"
C="$WORK/c/wazuh-certificates"
[[ -s "$C/wazuh-1-remoted.pem" && -s "$C/indexer-1.pem" ]] || die "certificates missing: $(ls "$C")"
genpw() { local p=""; until [[ ${#p} -eq 32 && "$p" =~ [A-Z] && "$p" =~ [a-z] && "$p" =~ [0-9] && "$p" =~ [.,_+:@%^=~-] ]]; do
  p="$(LC_ALL=C tr -dc 'A-Za-z0-9.,_+:@%^=~-' </dev/urandom | head -c 32)"; done; printf '%s' "$p"; }
ADMIN="$(genpw)"; KIB="$(genpw)"; IMGR="$(genpw)"; API="$(genpw)"; WUI="$(genpw)"
( umask 077
  printf 'WAZUH_INDEXER_ADMIN_PASSWORD=%s\nWAZUH_INDEXER_KIBANASERVER_PASSWORD=%s\nWAZUH_INDEXER_MANAGER_PASSWORD=%s\n' "$ADMIN" "$KIB" "$IMGR" >"$WORK/indexer.env"
  printf 'WAZUH_INDEXER_MANAGER_PASSWORD=%s\nWAZUH_MANAGER_API_PASSWORD=%s\nWAZUH_MANAGER_WUI_PASSWORD=%s\n' "$IMGR" "$API" "$WUI" >"$WORK/manager.env" )
# as the Wazuh Docker deployment sets them: root owner, the service group (101 in the images), 0640
mkdir -p "$WORK/m"; cp "$C"/root-ca.pem "$C"/wazuh-1-* "$WORK/m/"
chown 0:101 "$C"/* "$WORK/m"/*; chmod 640 "$C"/* "$WORK/m"/*; chown 0:0 "$C"/admin*; chmod 600 "$C"/admin*
chown 0:101 "$WORK/indexer.env" "$WORK/manager.env"; chmod 640 "$WORK/indexer.env" "$WORK/manager.env"

echo "== indexer: setup files from lib/wazuh5-setup.py"
sysctl -w vm.max_map_count=262144 >/dev/null 2>&1 || true
docker run -d --name "$IDX" -e OPENSEARCH_JAVA_OPTS="-Xms2g -Xmx2g" -e network.host=127.0.0.1 -e node.name=indexer-1 \
  -e cluster.initial_cluster_manager_nodes=indexer-1 -e discovery.seed_hosts=127.0.0.1 \
  -e plugins.security.allow_default_init_securityindex=true -e NODES_DN="$(openssl x509 -in "$C/indexer-1.pem" -noout -subject -nameopt RFC2253 | sed 's/^subject=//')" \
  -v "$WORK/indexer.env:/run/secrets/wazuh-credentials:ro" \
  -v "$C/root-ca.pem:/usr/share/wazuh-indexer/config/certs/root-ca.pem:ro" \
  -v "$C/indexer-1.pem:/usr/share/wazuh-indexer/config/certs/indexer.pem:ro" \
  -v "$C/indexer-1-key.pem:/usr/share/wazuh-indexer/config/certs/indexer-key.pem:ro" \
  -v "$C/admin.pem:/usr/share/wazuh-indexer/config/certs/admin.pem:ro" \
  -v "$C/admin-key.pem:/usr/share/wazuh-indexer/config/certs/admin-key.pem:ro" \
  "wazuh/wazuh-indexer:$VER" >/dev/null || die "indexer did not start"
X() { docker exec -i "$IDX" curl -s -k -K - -H 'Content-Type: application/json' "${@:3}" "https://127.0.0.1:9200$1" ${2:+-d "$2"} <<<"user = \"admin:$ADMIN\""; }
up() { for _ in $(seq 1 60); do X /_cluster/health 2>/dev/null | grep -q '"status":"\(green\|yellow\)"' && return 0; sleep 5; done; return 1; }
up || die "indexer not healthy: $(docker logs "$IDX" 2>&1 | tail -5)"
S=/usr/share/wazuh-indexer/config/wazuh-indexer-setup
docker cp "$IDX:$S" "$WORK/setup" >/dev/null
python3 "$ROOT/node/lib/wazuh5-setup.py" "$WORK/setup" 90 1 && docker cp "$WORK/setup/." "$IDX:$S/" >/dev/null \
  && docker exec -u 0 "$IDX" chown -R wazuh-indexer "$S" 2>/dev/null; docker restart "$IDX" >/dev/null
up || die "indexer not healthy after restart"
sleep 20
X /_plugins/_ism/policies/stream-events-policy | grep -q '"min_rollover_age":"90d"' \
  && pass "setup plugin loaded the installer's events policy (deleted 90 days after rollover)" \
  || fail "events retention policy not loaded"
X /_plugins/_ism/policies/stream-findings-policy | grep -q '"min_index_age":"1d"' \
  && pass "findings roll over daily (installer's policy)" || fail "findings policy"

echo "== manager: legacy channel off, 1517, enrollment token"
docker run -d --name "$MGR" --network "container:$IDX" -e WAZUH_INDEXER_HOSTS=127.0.0.1:9200 -e WAZUH_NODE_NAME=wazuh-1 \
  -e WAZUH_CLUSTER_NODES=127.0.0.1 -e WAZUH_CLUSTER_BIND_ADDR=127.0.0.1 \
  -v "$WORK/manager.env:/run/secrets/wazuh-credentials:ro" \
  -v "$WORK/m/root-ca.pem:/etc/wazuh-manager/certs/root-ca.pem:ro" -v "$WORK/m/root-ca.pem:/etc/wazuh-manager/certs/indexer-ca.pem:ro" \
  -v "$WORK/m/root-ca.pem:/etc/wazuh-manager/ca/root-ca.pem:ro" \
  -v "$WORK/m/wazuh-1-remoted.pem:/etc/wazuh-manager/certs/remoted.pem:ro" -v "$WORK/m/wazuh-1-remoted-key.pem:/etc/wazuh-manager/certs/remoted-key.pem:ro" \
  -v "$WORK/m/wazuh-1-apid.pem:/etc/wazuh-manager/certs/apid.pem:ro" -v "$WORK/m/wazuh-1-apid-key.pem:/etc/wazuh-manager/certs/apid-key.pem:ro" \
  "wazuh/wazuh-manager:$VER" >/dev/null || die "manager did not start"
mok() { timeout 20 docker exec "$MGR" /var/wazuh-manager/bin/wazuh-manager-control status 2>/dev/null | grep -q "wazuh-manager-remoted is running"; }
for _ in $(seq 1 120); do mok && break; sleep 5; done   # the first start waits for the indexer content (several minutes)
mok || die "manager not running: $(docker logs "$MGR" 2>&1 | tail -5)"
CONF=/etc/wazuh-manager/wazuh-manager.conf
docker cp "$MGR:$CONF" "$WORK/mgr.conf" >/dev/null
python3 "$ROOT/node/lib/wazuh5-conf.py" legacy-off "$WORK/mgr.conf"
put_back "$MGR" "$WORK/mgr.conf" "$CONF"
docker exec "$MGR" /var/wazuh-manager/bin/wazuh-manager-conf validate >/dev/null 2>&1 \
  && pass "Wazuh accepts the configuration with the 4.x channel off (wazuh-manager-conf validate)" || fail "configuration refused"
docker exec "$MGR" /var/wazuh-manager/bin/wazuh-manager-control restart >/dev/null 2>&1; sleep 20
listen() { docker exec "$IDX" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' \
  | python3 -c 'import sys; print("\n".join(sorted({str(int(l.split()[1].split(":")[1], 16)) for l in sys.stdin if l.split()[3:4] == ["0A"]}, key=int)))'; }
L="$(listen | tr '\n' ' ')"
[[ " $L " == *" 1517 "* && " $L " == *" 55000 "* ]] && pass "manager listens on 1517 (agents) and 55000 (API)" || fail "1517/55000 not listening ($L)"
[[ -n "${L// /}" && " $L " != *" 1514 "* && " $L " != *" 1515 "* && " $L " != *" 514 "* ]] && pass "1514, 1515 and 514 closed" || fail "legacy ports still open ($L)"
TOK="$WORK/token"; (umask 077; docker exec "$MGR" /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token \
  --address 127.0.0.1 --ttl 30d --description "siem-installer wazuh-1" >"$TOK" 2>/dev/null)
[[ "$(wc -l <"$TOK")" -le 1 && "$(head -c 3 "$TOK")" == eyJ ]] && pass "token minted as the role does: the token alone on stdout" \
  || fail "token output not a single token line"

echo "== agent: token enrollment, spool reader"
mkdir -p "$WORK/spool" && chmod 777 "$WORK/spool" && install -m 666 /dev/null "$WORK/spool/siem-queue.log"
sed 's/./X/20' "$TOK" >"$WORK/badtoken"
docker run -d --name "$BAD" --network "container:$IDX" -e WAZUH_ENROLLMENT_TOKEN="$(cat "$WORK/badtoken")" -e WAZUH_AGENT_NAME=bad \
  "wazuh/wazuh-agent:$VER" >/dev/null
docker run -d --name "$AG" --network "container:$IDX" -e WAZUH_ENROLLMENT_TOKEN="$(cat "$TOK")" -e WAZUH_AGENT_NAME=wazuh-1-local \
  -v "$WORK/spool:/var/ossec/logs/siem-queue" "wazuh/wazuh-agent:$VER" >/dev/null
connected() { docker exec "$1" grep -q "status='connected'" /var/ossec/var/run/wazuh-agentd.state 2>/dev/null; }
for _ in $(seq 1 24); do connected "$AG" && break; sleep 5; done
connected "$AG" && pass "agent enrolled with the token over 1517 and connected" || fail "agent not connected"
connected "$BAD" && fail "an agent with a tampered token connected" || pass "a tampered token is refused"
docker exec "$AG" sh -c 'cat >>/var/ossec/etc/ossec.conf <<X
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/siem-queue/siem-queue.log</location>
    <only-future-events>no</only-future-events>
  </localfile>
</ossec_config>
X
printf "logcollector.max_lines=9000\nlogcollector.queue_size=220000\n" >>/var/ossec/etc/local_internal_options.conf'
docker cp "$AG:/var/ossec/etc/ossec.conf" "$WORK/agent.conf" >/dev/null
python3 "$ROOT/node/lib/wazuh5-conf.py" agent-batch "$WORK/agent.conf"
put_back "$AG" "$WORK/agent.conf" /var/ossec/etc/ossec.conf
docker exec "$AG" sh -c '/var/ossec/bin/wazuh-logcollector -t' >/dev/null 2>&1 && pass "agent accepts the spool reader and batch settings" || fail "agent refused the settings"
docker exec "$AG" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1
for _ in $(seq 1 24); do sleep 5; connected "$AG" && break; done
connected "$AG" && pass "agent connected again after the restart" || fail "agent did not reconnect"

echo "== flow"
X /_plugins/_content_manager/policy/standard '{"resource":{"enabled":true,"index_unclassified_events":true,"index_discarded_events":false}}' -X PUT \
  | grep -q '"status":200' && pass "standard policy keeps events no integration decodes (as the indexer role sets it)" || fail "policy update"
sleep 30
NONCE="SIEME2E$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
d="$(mktemp -d)"; echo '{"options":{"wazuh_major":"5.0"}}' >"$d/node.json"
MSG="$(bash -c "source $ROOT/node/lib/common.sh 2>/dev/null; SIEM_ETC=$d; e2e_msg $NONCE agent")"; rm -rf "$d"
U0="$(X /wazuh-events-v5-unclassified/_count | python3 -c 'import json,sys;print(json.load(sys.stdin).get("count",0))' 2>/dev/null || echo 0)"
printf '<14>%s fwd-1 %s\n' "$(date '+%b %e %H:%M:%S')" "$MSG" >>"$WORK/spool/siem-queue.log"
cnt() { X "/wazuh-events-v5*/_count" "$1" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("count",0))' 2>/dev/null || echo 0; }
found=0; for _ in $(seq 1 24); do [[ "$(cnt "{\"query\":{\"term\":{\"user.name\":\"siem-e2e-$NONCE\"}}}")" -ge 1 ]] && { found=1; break; }; sleep 5; done
((found)) && pass "end-to-end line found in the indexer by user.name, as the health check searches it" || fail "end-to-end line not found"
# The manager loads the changed policy at its next content sync (about every 2 minutes): send a line that no
# integration decodes every 20 s until one is kept, and report how long it took
U1="$U0"; t0=$SECONDS
while ((SECONDS - t0 < 300)); do
  printf '%s dev-1 appliance: SIEM-UNDECODED free text line %s\n' "$(date '+%b %e %H:%M:%S')" "$NONCE" >>"$WORK/spool/siem-queue.log"
  sleep 20
  U1="$(X /wazuh-events-v5-unclassified/_count | python3 -c 'import json,sys;print(json.load(sys.stdin).get("count",0))' 2>/dev/null || echo 0)"
  ((U1 > U0)) && break
done
((U1 > U0)) && pass "lines no integration decodes are indexed (wazuh-events-v5-unclassified $U0 -> $U1, $((SECONDS - t0)) s after the policy change)" \
  || fail "undecoded lines dropped for 5 minutes after the policy change"

send() { # send IP N RATE: N sshd lines from IP at RATE lines/s into the spool
  python3 - "$WORK/spool/siem-queue.log" "$1" "$2" "$3" <<'PY'
import sys, time
f, ip, n, rate = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
t = time.strftime('%b %e %H:%M:%S'); i = 0
with open(f, 'a') as out:
    while i < n:
        st = time.time()
        for _ in range(min(rate, n - i)):
            out.write(f"{t} web sshd[99]: Failed password for invalid user u{i} from {ip} port 2222 ssh2\n"); i += 1
        out.flush(); time.sleep(max(0, 1 - (time.time() - st)))
PY
}
waitn() { local ip="$1" want="$2" n=0; for _ in $(seq 1 30); do n="$(cnt "{\"query\":{\"term\":{\"source.ip\":\"$ip\"}}}")"; [[ "$n" -ge "$want" ]] && break; sleep 10; done; echo "$n"; }
echo "== load"
send 203.0.113.21 20000 4000; n="$(waitn 203.0.113.21 20000)"
[[ "$n" == 20000 ]] && pass "burst: 20000 of 20000 lines indexed at 4000 lines/s" || fail "burst: $n of 20000"
( send 203.0.113.22 10000 1000 ) & sleep 2; docker pause "$IDX" >/dev/null; sleep 60; docker unpause "$IDX" >/dev/null; wait
n="$(waitn 203.0.113.22 10000)"
[[ "$n" == 10000 ]] && pass "indexer paused 60 s: 10000 of 10000 lines indexed afterwards" || fail "indexer pause: $n of 10000"
( send 203.0.113.23 40000 2000 ) & sleep 5; docker restart "$MGR" >/dev/null; wait; sleep 30
n="$(waitn 203.0.113.23 40000)"
measure "manager restarted during 40000 lines: $n indexed (Wazuh 5 loses the lines the manager held when it stopped)"

echo "== secrets"
docker logs "$MGR" 2>&1 | grep -qF "$API" && fail "manager log shows the API password" || pass "no generated password in the manager log"
grep -rqF "$ADMIN" "$WORK/agent.conf" "$WORK/mgr.conf" && fail "a password in a generated configuration" || pass "no password in the configurations the installer writes"

echo "PASSED $PASS, FAILED $FAIL"
((FAIL == 0))
