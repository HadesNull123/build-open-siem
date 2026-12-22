#!/usr/bin/env bash
# The intake (6514) and Kafka refuse clients without a certificate from the cluster CA (run tests/pipeline-rig.sh up first).
#   1. TLS to 6514 with no client certificate      -> handshake refused, nothing reaches the managers
#   2. TLS to 6514 with a certificate from another CA -> handshake refused
#   3. Kafka with no client certificate              -> no metadata, no produce
#   4. Kafka with a certificate from another CA      -> refused
#   5. the rig's own sender (cluster certificate)    -> accepted (control)
set -uo pipefail
W="${RIG_DIR:-/tmp/bos-rig}"; NET=bos-rig; R="$(cd "$(dirname "$0")" && pwd)/pipeline-rig.sh"
ip_of() { docker inspect "$1" --format "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}"; }
pass=0; fail=0
ok() { echo "PASS  $1"; pass=$((pass + 1)); }
ko() { echo "FAIL  $1"; fail=$((fail + 1)); }
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
openssl ecparam -name prime256v1 -genkey -noout -out "$T/rogue-ca.key" 2>/dev/null
openssl req -x509 -new -key "$T/rogue-ca.key" -subj "/CN=Rogue CA" -days 1 -out "$T/rogue-ca.crt" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$T/rogue.key" 2>/dev/null
openssl req -new -key "$T/rogue.key" -subj "/CN=rogue" -out "$T/rogue.csr" 2>/dev/null
openssl x509 -req -in "$T/rogue.csr" -CA "$T/rogue-ca.crt" -CAkey "$T/rogue-ca.key" -CAcreateserial -days 1 -out "$T/rogue.crt" 2>/dev/null
run="rej-$RANDOM"

try_6514() { # try_6514 HOST CERT KEY: 0 when 20 lines were written and the server kept the connection
  python3 - "$1" "$W/certs/ca.crt" "${2:-}" "${3:-}" "$run" <<'PY'
import socket, ssl, sys, time
host, ca, crt, key, run = sys.argv[1:6]
ctx = ssl.create_default_context(cafile=ca); ctx.check_hostname = False
ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
if crt: ctx.load_cert_chain(crt, key)
try:
    s = ctx.wrap_socket(socket.create_connection((host, 6514), timeout=5))
    for x in range(20):
        s.sendall(f"Dec 22 04:00:00 rogue sshd[1]: Failed password for invalid user {run}-{x} from 198.51.100.9 port 4 ssh2\n".encode())
        time.sleep(0.05)
    s.settimeout(2)
    try:
        if s.recv(1) == b"": sys.exit(1)      # TLS 1.3: the refusal arrives after the handshake as a close
    except socket.timeout: pass
    sys.exit(0)
except (ssl.SSLError, ConnectionError, OSError):
    sys.exit(1)
PY
}
fwd="$(ip_of rig-fwd-1)"
if try_6514 "$fwd"; then ko "6514 accepted a client without a certificate"; else ok "6514 refuses a client without a certificate"; fi
if try_6514 "$fwd" "$T/rogue.crt" "$T/rogue.key"; then ko "6514 accepted a certificate from another CA"; else ok "6514 refuses a certificate from another CA"; fi

kafka_try() { # kafka_try PROPS: 0 when the broker answered a metadata request
  docker cp "$1" rig-kafka-1:/tmp/try.properties >/dev/null
  local out
  out="$(docker exec rig-kafka-1 timeout 40 /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka-2:9092 \
    --command-config /tmp/try.properties --list 2>/dev/null)"
  grep -qx 'siem-logs' <<<"$out"
}
printf 'security.protocol=SSL\nssl.truststore.type=PEM\nssl.truststore.location=/certs/ca.crt\nssl.endpoint.identification.algorithm=\nrequest.timeout.ms=8000\ndefault.api.timeout.ms=15000\n' >"$T/nocert.properties"
if kafka_try "$T/nocert.properties"; then ko "Kafka answered a client without a certificate"; else ok "Kafka refuses a client without a certificate"; fi
cat "$T/rogue.key" "$T/rogue.crt" >"$T/rogue.pem"; docker cp "$T/rogue.pem" rig-kafka-1:/tmp/rogue.pem >/dev/null
printf 'security.protocol=SSL\nssl.keystore.type=PEM\nssl.keystore.location=/tmp/rogue.pem\nssl.truststore.type=PEM\nssl.truststore.location=/certs/ca.crt\nssl.endpoint.identification.algorithm=\nrequest.timeout.ms=8000\ndefault.api.timeout.ms=15000\n' >"$T/rogue.properties"
if kafka_try "$T/rogue.properties"; then ko "Kafka answered a certificate from another CA"; else ok "Kafka refuses a certificate from another CA"; fi
docker exec -u 0 rig-kafka-1 rm -f /tmp/try.properties /tmp/rogue.pem

sleep 20
n="$(bash "$R" count "$run" | awk '/delivered/{print $3}')"
if [[ "${n:-0}" -eq 0 ]]; then ok "no event from a refused client reached a manager"; else ko "$n events from a refused client reached a manager"; fi
if kafka_try "$W/certs/client.properties"; then ok "Kafka answers a client with a cluster certificate (control)"; else ko "Kafka refused the cluster certificate (control)"; fi
RUN="ok-$RANDOM" bash "$R" send 200 0 >/dev/null && ok "6514 accepts the cluster certificate (control)" || ko "6514 refused the cluster certificate (control)"
echo "cert-reject: $pass passed, $fail failed"; [[ $fail -eq 0 ]]
