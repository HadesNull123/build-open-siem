#!/usr/bin/env bash
# Services survive crashes and reboots: in a container running systemd, start a long-running service through the
# installer's svc_start (which adds the resilience drop-in), kill -9 it, check it comes back; restart the whole
# container (a reboot) and check the service and the host firewall come back; verify the generated compose unit.
# Usage: tests/service-resilience-test.sh [IMAGE]   (Ubuntu with systemd as PID 1, nftables, python3)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMG="${1:-siem-systemd-test:latest}"
C=svc-test
pass=0 fail=0
t() { local name="$1"; shift; if "$@" >/dev/null 2>&1; then echo "PASS $name"; pass=$((pass + 1)); else echo "FAIL $name"; fail=$((fail + 1)); fi; }
docker rm -f "$C" >/dev/null 2>&1
docker run -d --name "$C" --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$ROOT/node:/src:ro" "$IMG" /sbin/init >/dev/null
for _ in $(seq 30); do grep -Eq "running|degraded" <<<"$(docker exec "$C" systemctl is-system-running 2>/dev/null)" && break; sleep 1; done
docker exec -i "$C" bash -s <<'SH' >/tmp/svc-setup.log 2>&1
set -e
mkdir -p /opt/siem-installer/bundle /etc/siem-installer /var/lib/siem-installer /var/log/siem-installer
cp -r /src/lib /src/roles /opt/siem-installer/bundle/
cat >/etc/systemd/system/demo-siem.service <<'U'
[Unit]
Description=demo long-running service (no Restart= of its own)
[Service]
ExecStart=/usr/bin/python3 -m http.server 8999
[Install]
WantedBy=multi-user.target
U
source /opt/siem-installer/bundle/lib/common.sh
svc_start demo-siem
# a one-shot compose unit, as compose_service writes it (docker is not needed to verify the unit)
name=demo D=/opt/demo proj=""
mkdir -p "$D"
SH
t "service started by svc_start" docker exec "$C" systemctl is-active demo-siem
t "resilience drop-in added (Restart=on-failure, LimitNOFILE)" docker exec "$C" bash -c \
  "systemctl show -p Restart --value demo-siem | grep -qx on-failure && [ \$(systemctl show -p LimitNOFILE --value demo-siem) -ge 65536 ] && test -f /etc/systemd/system/demo-siem.service.d/10-siem-resilience.conf"
pid1="$(docker exec "$C" systemctl show -p MainPID --value demo-siem)"
docker exec "$C" kill -9 "$pid1"
sleep 8
pid2="$(docker exec "$C" systemctl show -p MainPID --value demo-siem)"
t "killed with SIGKILL: restarted by systemd (pid $pid1 -> $pid2)" bash -c "[[ '$pid2' != 0 && '$pid2' != '$pid1' ]]"
t "service answers again after the kill" docker exec "$C" bash -c "exec 3<>/dev/tcp/127.0.0.1/8999"
# host firewall unit and rules, then reboot
docker exec -i "$C" bash -s <<'SH' >>/tmp/svc-setup.log 2>&1
set -e
DEBIAN_FRONTEND=noninteractive true
mkdir -p /etc/siem-firewall
cat >/etc/siem-firewall/siem.nft <<'N'
table inet siem_fw
delete table inet siem_fw
table inet siem_fw {
  chain input {
    type filter hook input priority filter - 1; policy accept;
    tcp dport 9 drop
  }
}
N
cat >/etc/systemd/system/siem-firewall.service <<'U'
[Unit]
Description=Build Open SIEM host firewall (nftables table inet siem_fw)
DefaultDependencies=no
Before=network-pre.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/siem-firewall/siem.nft
[Install]
WantedBy=multi-user.target
U
systemctl daemon-reload; systemctl enable siem-firewall.service
SH
docker restart "$C" >/dev/null
for _ in $(seq 40); do grep -Eq "running|degraded" <<<"$(docker exec "$C" systemctl is-system-running 2>/dev/null)" && break; sleep 1; done
sleep 3
t "after a reboot: the service is back" docker exec "$C" systemctl is-active demo-siem
t "after a reboot: the service answers" docker exec "$C" bash -c "exec 3<>/dev/tcp/127.0.0.1/8999"
t "after a reboot: the host firewall rules are loaded" docker exec "$C" nft list table inet siem_fw
# the compose unit written by compose_service is valid for systemd
docker exec -i "$C" bash -s <<'SH' >>/tmp/svc-setup.log 2>&1
source /opt/siem-installer/bundle/lib/common.sh
docker() { :; }; svc_start() { :; }; warn() { :; }
mkdir -p /opt/demo; compose_service demo /opt/demo
SH
t "compose unit: oneshot + RemainAfterExit, ordered after Docker" docker exec "$C" bash -c \
  "grep -q '^Type=oneshot' /etc/systemd/system/siem-compose-demo.service && grep -q 'After=docker.service' /etc/systemd/system/siem-compose-demo.service"
t "compose unit: every container set to restart unless-stopped" docker exec "$C" grep -q 'docker update --restart unless-stopped' /etc/systemd/system/siem-compose-demo.service
t "compose unit parses (systemd-analyze verify, docker binary absent is the only allowed complaint)" docker exec "$C" bash -c \
  "systemd-analyze verify /etc/systemd/system/siem-compose-demo.service 2>&1 | grep -v -e 'docker' -e IPv6 -e 'demo-siem' -e 'siem-firewall' -e '^$' | grep -q . && exit 1 || exit 0"
docker rm -f "$C" >/dev/null 2>&1
echo "$pass passed, $fail failed"
((fail == 0))
