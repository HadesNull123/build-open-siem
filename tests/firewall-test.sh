#!/usr/bin/env bash
# Optional host firewall (role firewall): builds the allow-list for a node with an admin UI (443), a cluster port
# (Kafka 9092) and an intake port (syslog TLS 6514), loads it in a container with NET_ADMIN, then checks from four
# clients which ports they reach: a cluster node, the admin network, a log source and an outsider. Also checks the
# rules survive a flush + reload from the saved file, the open SSH session is kept, and the rollback removes rules.
# Usage: tests/firewall-test.sh [IMAGE]   (an Ubuntu image with nftables, python3 and openssh-server)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMG="${1:-siem-fw-test:latest}"
NET=fw-net
pass=0 fail=0
ok() { if "$@" >/dev/null 2>&1; then echo "PASS $T"; pass=$((pass + 1)); else echo "FAIL $T"; fail=$((fail + 1)); fi; }
no() { if "$@" >/dev/null 2>&1; then echo "FAIL $T"; fail=$((fail + 1)); else echo "PASS $T"; pass=$((pass + 1)); fi; }
docker network inspect "$NET" >/dev/null 2>&1 || docker network create --subnet 10.77.0.0/24 "$NET" >/dev/null
for c in fw-node fw-cluster fw-admin fw-logsrc fw-outsider; do docker rm -f "$c" >/dev/null 2>&1; done
docker run -d --name fw-node --cap-add NET_ADMIN --network "$NET" --ip 10.77.0.5 -v "$ROOT/node:/src:ro" "$IMG" sleep infinity >/dev/null
for c in cluster:10.77.0.10 admin:10.77.0.50 logsrc:10.77.0.70 outsider:10.77.0.200; do
  docker run -d --name "fw-${c%%:*}" --network "$NET" --ip "${c##*:}" "$IMG" sleep infinity >/dev/null
done
# fake node: dashboard (443, admin), Kafka (9092, cluster), forwarder (6514, intake); cluster = 10.77.0.10 and itself
docker exec -i fw-node bash -s <<'SH'
mkdir -p /etc/siem-installer /opt/siem-installer/bundle /var/lib/siem-installer /var/log/siem-installer /run/sshd
cp -r /src/lib /src/roles /opt/siem-installer/bundle/
cat >/etc/siem-installer/node.json <<'J'
{"node_id": "n1", "my_ip": "10.77.0.5", "my_host": "fw-node", "roles": {"wazuh-dashboard": {}, "kafka": {}, "log-pipeline": {}},
 "open_ports": [443, 6514, 9092, 9093], "firewall": {"enabled": true, "admin_cidr": "10.77.0.48/29"},
 "options": {"trusted_cidr": "10.77.0.64/26"}}
J
echo '{"nodes": [{"hostname": "fw-cluster", "ip": "10.77.0.10", "roles": {}}, {"hostname": "fw-node", "ip": "10.77.0.5", "roles": {}}]}' >/tmp/cluster.json
for p in 443 9092 6514; do nohup python3 -m http.server "$p" >/dev/null 2>&1 & done
ssh-keygen -A >/dev/null; /usr/sbin/sshd
SH
sleep 1
docker exec fw-node bash -c 'set -e; source /opt/siem-installer/bundle/lib/common.sh; source /opt/siem-installer/bundle/roles/firewall.sh
  cluster_json() { cat /tmp/cluster.json; }; report() { :; }; publish_fact() { :; }; BOOT_URL=https://10.77.0.1:8443 NODE_TOKEN=
  SIEM_FW_ROLLBACK_SECS=600 s_nftables >/dev/null && SIEM_FW_ROLLBACK_SECS=600 s_rules && s_service; kill "$(cat /run/siem-fw-rollback.pid)" 2>/dev/null; true' \
  >/tmp/fw-apply.log 2>&1
T="rules generated, checked by nft and loaded"; ok docker exec fw-node nft list table inet siem_fw
reach() { docker exec "$1" timeout 3 bash -c "exec 3<>/dev/tcp/10.77.0.5/$2"; }
for p in 22 443 9092 6514; do
  case $p in 22|443) want="cluster admin" ;; 9092) want="cluster" ;; 6514) want="cluster logsrc" ;; esac
  for c in cluster admin logsrc outsider; do
    T="port $p from $c"
    if [[ " $want " == *" $c "* ]]; then T="$T allowed"; ok reach "fw-$c" "$p"; else T="$T blocked"; no reach "fw-$c" "$p"; fi
  done
done
# an SSH session opened before the rules stays up
docker exec fw-node bash -c 'nft delete table inet siem_fw'
docker exec -d fw-outsider bash -c 'exec 3<>/dev/tcp/10.77.0.5/22; sleep 30; echo still >&3; cat <&3 >/tmp/banner'
sleep 1
docker exec fw-node bash -c 'nft -f /etc/siem-firewall/siem.nft'
sleep 2
T="connection opened before the rules is kept (established)"; ok docker exec fw-node bash -c "ss -Htn state established '( sport = :22 )' | grep -q 10.77.0.200"
T="new connection from the outsider still blocked"; no reach fw-outsider 22
# persistence: flush everything, reload from the saved file (what siem-firewall.service runs at boot)
docker exec fw-node bash -c 'nft flush ruleset; nft -f /etc/siem-firewall/siem.nft'
T="reloaded from /etc/siem-firewall/siem.nft (boot unit)"; ok docker exec fw-node nft list table inet siem_fw
T="after reload: Kafka still blocked from the admin network"; no reach fw-admin 9092
T="boot unit written"; ok docker exec fw-node test -f /etc/systemd/system/siem-firewall.service
T="Docker-published ports filtered in the forward hook"; ok docker exec fw-node bash -c "nft list chain inet siem_fw forward | grep -q 'ct original proto-dst'"
# rollback: rules disappear by themselves when not confirmed
docker exec fw-node bash -c 'source /opt/siem-installer/bundle/lib/common.sh; source /opt/siem-installer/bundle/roles/firewall.sh
  SIEM_FW_ROLLBACK_SECS=3 fw_apply /etc/siem-firewall/siem.nft >/dev/null 2>&1; rm -f /run/siem-fw-rollback.pid'
docker exec fw-node bash -c 'source /opt/siem-installer/bundle/lib/common.sh; NODE_TOKEN=x; api() { return 1; }; source /opt/siem-installer/bundle/roles/firewall.sh
  SIEM_FW_ROLLBACK_SECS=3 fw_apply /etc/siem-firewall/siem.nft' >/dev/null 2>&1
sleep 5
T="unconfirmed rules (bootstrap unreachable) rolled back automatically"; no docker exec fw-node nft list table inet siem_fw
T="siem-firewall-off installed"; ok docker exec fw-node test -x /usr/local/sbin/siem-firewall-off
echo "--- generated summary:"; docker exec fw-node sed -n 's/^# summary //p' /etc/siem-firewall/siem.nft
for c in fw-node fw-cluster fw-admin fw-logsrc fw-outsider; do docker rm -f "$c" >/dev/null 2>&1; done
echo "$pass passed, $fail failed"
((fail == 0))
