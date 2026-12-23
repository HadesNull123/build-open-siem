#!/usr/bin/env bash
# Failover test of the floating intake address and of the local S3 balancer, with containers.
#   1. Two "forwarders" run keepalived with the configuration that node/lib/ha.sh renders and the health check
#      of the log-pipeline role (6514 listening and Vector's health API answering, simulated by a small server).
#      A sender connects to the floating address: it reaches forwarder 1, then forwarder 2 when forwarder 1's
#      service stops or the whole machine freezes, then forwarder 1 again once it is healthy.
#   2. A machine runs the S3 balancer that ha.sh renders in front of two TLS "SeaweedFS" servers whose
#      certificates name 127.0.0.1 (as the installer's node certificates do). Requests verified against the CA
#      keep succeeding when one server dies.
# Needs Docker. Behind a proxy: PROXY=http://host:port (and APT_CA=/path/ca.crt if it re-signs TLS).
# Usage: tests/vip-failover-test.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMG=siem-keepalived-test NET=bos-vip SUB=172.31.0 VIP=172.31.0.100
W="$(mktemp -d /tmp/bos-vip.XXXXXX)"
pass=0 fail=0
t() { local name="$1"; shift; if "$@"; then echo "PASS $name"; pass=$((pass + 1)); else echo "FAIL $name"; fail=$((fail + 1)); fi; }
cleanup() { docker rm -f vip-fwd-1 vip-fwd-2 vip-s3-1 vip-s3-2 vip-lb >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

if [[ -z "$(docker images -q "$IMG")" ]]; then
  # apt over HTTPS (works behind a proxy that only allows CONNECT); APT_CA = extra CA file for that proxy
  docker rm -f vip-build >/dev/null 2>&1 || true
  docker run --name vip-build -e "https_proxy=${PROXY:-}" ${APT_CA:+-v "$APT_CA:/apt-ca.crt:ro"} ubuntu:24.04 bash -c "
    set -e; sed -i 's#http://#https://#g' /etc/apt/sources.list.d/ubuntu.sources
    o=(); [ -f /apt-ca.crt ] && o=(-o Acquire::https::CAInfo=/apt-ca.crt)
    apt-get \"\${o[@]}\" update -qq && DEBIAN_FRONTEND=noninteractive apt-get \"\${o[@]}\" install -y -qq keepalived haproxy iproute2 python3 curl openssl >/dev/null
    rm -rf /var/lib/apt/lists/*" >/dev/null
  docker commit --change "ENV https_proxy=" vip-build "$IMG" >/dev/null; docker rm -f vip-build >/dev/null
fi
docker network create --subnet "$SUB.0/24" "$NET" >/dev/null

# ---- 1. floating intake address
CHECK="$(sed -n 's/^  vip_setup log-pipeline "\(.*\)"$/\1/p' "$ROOT/node/roles/log-pipeline.sh")"
[[ -n "$CHECK" ]] || { echo "FAIL could not read the forwarder health check from log-pipeline.sh"; exit 1; }
cat >"$W/svc.py" <<'PY'
# A forwarder stand-in: 6514 answers with the host name, 8686 /health answers 200 (like Vector's API)
import http.server, socket, socketserver, threading
host = socket.gethostname()
class T(socketserver.BaseRequestHandler):
    def handle(self): self.request.sendall((host + "\n").encode())
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self): self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self, *a): pass
socketserver.ThreadingTCPServer.allow_reuse_address = True
threading.Thread(target=socketserver.ThreadingTCPServer(("0.0.0.0", 6514), T).serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", 8686), H).serve_forever()
PY
for i in 1 2; do
  docker run -d --name "vip-fwd-$i" --hostname "vip-fwd-$i" --net "$NET" --ip "$SUB.1$i" --cap-add NET_ADMIN --cap-add NET_RAW \
    -v "$ROOT/node/lib:/siem-lib:ro" -v "$W:/w:ro" "$IMG" sleep infinity >/dev/null
  peer="$SUB.1$(( 3 - i ))"
  docker exec "vip-fwd-$i" bash -c "
    set -e
    source /siem-lib/ha.sh
    mkdir -p /etc/keepalived/siem.d
    printf '#!/bin/sh\n%s\n' \"$CHECK\" > /usr/local/sbin/siem-vip-check-intake; chmod 755 /usr/local/sbin/siem-vip-check-intake
    vip_render intake 51 $VIP/24 eth0 $SUB.1$i $(( 200 - i )) /usr/local/sbin/siem-vip-check-intake $peer > /etc/keepalived/siem.d/intake.conf
    vip_main_conf > /etc/keepalived/keepalived.conf
    keepalived -t -f /etc/keepalived/keepalived.conf
    nohup python3 /w/svc.py >/dev/null 2>&1 &
    nohup keepalived -n -l -f /etc/keepalived/keepalived.conf >/var/log/keepalived.log 2>&1 &
  "
done
holder() { for i in 1 2; do grep -q " $VIP/" <<<"$(docker exec "vip-fwd-$i" ip -o -4 addr show eth0 2>/dev/null)" && echo "vip-fwd-$i"; done; }
send() { docker run --rm --net "$NET" "$IMG" timeout 3 bash -c "exec 3<>/dev/tcp/$VIP/6514; head -1 <&3" 2>/dev/null; }
wait_for() { # wait_for EXPECTED_HOLDER SECONDS -> prints the seconds it took
  local s=0; while (( s < $2 )); do [[ "$(holder | paste -sd,)" == "$1" ]] && { echo "$s"; return 0; }; sleep 1; s=$((s + 1)); done; return 1
}
t "keepalived accepts the rendered configuration on both forwarders" docker exec vip-fwd-2 test -f /etc/keepalived/keepalived.conf
s="$(wait_for vip-fwd-1 20)" && t "forwarder 1 (lowest ordinal) takes the floating address ($s s)" true \
  || t "forwarder 1 takes the floating address" false
t "a sender connecting to $VIP:6514 reaches forwarder 1" test "$(send)" = vip-fwd-1
t "only one forwarder holds the address" test "$(holder | wc -l)" = 1

docker exec vip-fwd-1 pkill -f svc.py
s="$(wait_for vip-fwd-2 20)" && t "forwarder 1's service stops: the address moves to forwarder 2 in $s s" true \
  || t "the address moves to forwarder 2 when forwarder 1's service stops" false
t "the same sender now reaches forwarder 2" test "$(send)" = vip-fwd-2

docker exec -d vip-fwd-1 python3 /w/svc.py
s="$(wait_for vip-fwd-1 60)" && t "forwarder 1 healthy again: it takes the address back after the 30 s delay ($s s)" true \
  || t "forwarder 1 takes the address back" false
t "the sender reaches forwarder 1 again" test "$(send)" = vip-fwd-1

docker pause vip-fwd-1 >/dev/null
s=0; until grep -q " $VIP/" <<<"$(docker exec vip-fwd-2 ip -o -4 addr show eth0)" || (( s >= 20 )); do sleep 1; s=$((s + 1)); done
t "forwarder 1 freezes (machine down): forwarder 2 takes the address in $s s" docker exec vip-fwd-2 bash -c "ip -o -4 addr show eth0 | grep -q ' $VIP/'"
t "the sender reaches forwarder 2 while forwarder 1 is down" test "$(send)" = vip-fwd-2
docker unpause vip-fwd-1 >/dev/null

# ---- 2. local S3 balancer
mkdir -p "$W/pki"
(
  cd "$W/pki"
  openssl ecparam -name prime256v1 -genkey -noout -out ca.key 2>/dev/null
  openssl req -x509 -new -key ca.key -subj "/CN=test cluster CA" -days 1 -out ca.crt 2>/dev/null
  for i in 1 2; do
    openssl ecparam -name prime256v1 -genkey -noout -out "s3-$i.key" 2>/dev/null
    openssl req -new -key "s3-$i.key" -subj "/CN=s3-$i" -out "s3-$i.csr" 2>/dev/null
    printf 'subjectAltName=IP:%s.2%s,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' "$SUB" "$i" >"s3-$i.ext"
    openssl x509 -req -in "s3-$i.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile "s3-$i.ext" -out "s3-$i.crt" 2>/dev/null
  done
  chmod 644 ./*
)
cat >"$W/s3.py" <<'PY'
import http.server, socket, ssl, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(socket.gethostname().encode())
    def log_message(self, *a): pass
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(sys.argv[1], sys.argv[2])
class S(http.server.ThreadingHTTPServer):
    # TLS handshake in the connection's own thread, so a health check that connects and closes blocks nothing
    def finish_request(self, request, client_address):
        super().finish_request(ctx.wrap_socket(request, server_side=True), client_address)
    def handle_error(self, request, client_address): pass
S(("0.0.0.0", 8333), H).serve_forever()
PY
for i in 1 2; do
  docker run -d --name "vip-s3-$i" --hostname "vip-s3-$i" --net "$NET" --ip "$SUB.2$i" -v "$W:/w:ro" "$IMG" \
    python3 /w/s3.py "/w/pki/s3-$i.crt" "/w/pki/s3-$i.key" >/dev/null
done
docker run -d --name vip-lb --net "$NET" -v "$ROOT/node/lib:/siem-lib:ro" -v "$W:/w:ro" "$IMG" sleep infinity >/dev/null
docker exec vip-lb bash -c "source /siem-lib/ha.sh; printf '1 s3-1 $SUB.21 healthy\n2 s3-2 $SUB.22 healthy\n' | s3_lb_render > /etc/haproxy/siem-s3.cfg; haproxy -c -q -f /etc/haproxy/siem-s3.cfg && haproxy -D -f /etc/haproxy/siem-s3.cfg"
sleep 3
get() { docker exec vip-lb curl --noproxy "*" -fsS --max-time 5 --cacert /w/pki/ca.crt https://127.0.0.1:18333/; }
seen="$(for _ in 1 2 3 4 5 6; do get; echo; done | sort -u | paste -sd,)"
t "S3 balancer: TLS verified against the cluster CA at 127.0.0.1, both servers used ($seen)" test "$seen" = "vip-s3-1,vip-s3-2"
docker rm -f vip-s3-1 >/dev/null
okc=0; for _ in $(seq 1 10); do [[ "$(get 2>/dev/null)" == vip-s3-2 ]] && okc=$((okc + 1)); done
t "one SeaweedFS server dies: 10 of 10 requests right after still succeed ($okc/10)" test "$okc" = 10

echo
echo "$pass passed, $fail failed"
(( fail == 0 ))
