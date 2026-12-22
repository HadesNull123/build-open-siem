#!/usr/bin/env bash
# Builds the queued log pipeline of Build Open SIEM from containers and drives it, to measure it:
#   sender (TLS client cert) -> Vector forwarder :6514 -> Kafka topic siem-logs (3 brokers, mutual TLS, RF 3,
#   min ISR 2) -> Vector consumer on each Wazuh manager (group siem-managers) -> daily spool file ->
#   siem-spool-pacer (fixed lines/s) -> one spool file -> Wazuh logcollector -> analysisd, as on a node
# The Vector configurations are produced by the same functions as the log-pipeline and wazuh-server roles.
#   tests/pipeline-rig.sh up            start everything (2 forwarders, 2 managers, 3 brokers)
#   tests/pipeline-rig.sh send N RATE   send N numbered events, RATE per second (0 = as fast as possible)
#   tests/pipeline-rig.sh count         delivered unique events, manager drops, Kafka consumer lag
#   tests/pipeline-rig.sh down
# Needs Docker and the images apache/kafka, timberio/vector, haproxy and wazuh/wazuh-manager.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
W="${RIG_DIR:-/tmp/bos-rig}"; NET=bos-rig
KAFKA_IMG="${KAFKA_IMG:-apache/kafka:4.4.0}"; VECTOR_IMG="${VECTOR_IMG:-timberio/vector:0.51.1-debian}"
WAZUH_IMG="${WAZUH_IMG:-wazuh/wazuh-manager:4.14.12}"
MANAGER_MAX_EPS="${MANAGER_MAX_EPS:-3000}"   # 2 managers share a 4-vCPU test machine; a dedicated 4-vCPU manager takes the 4,500 default
ip_of() { docker inspect "$1" --format "{{(index .NetworkSettings.Networks \"$NET\").IPAddress}}"; }

certs() {
  mkdir -p "$W/certs"; cd "$W/certs"
  openssl ecparam -name secp384r1 -genkey -noout -out ca.key
  openssl req -x509 -new -key ca.key -subj "/CN=Rig cluster CA" -days 3 -out ca.crt
  for n in kafka-1 kafka-2 kafka-3 fwd-1 fwd-2 mgr-1 mgr-2 sender; do
    openssl ecparam -name prime256v1 -genkey -noout | openssl pkcs8 -topk8 -nocrypt -out "$n.key"
    openssl req -new -key "$n.key" -subj "/CN=$n" -out "$n.csr"
    printf 'subjectAltName=DNS:%s,DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth,clientAuth\n' "$n" >"$n.ext"
    openssl x509 -req -in "$n.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 3 -extfile "$n.ext" -out "$n.crt"
    cat "$n.key" "$n.crt" >"$n.pem"
  done
  chmod 644 ./*; cd - >/dev/null
} 2>/dev/null

up() {
  rm -rf "$W"; mkdir -p "$W"; certs
  docker network create "$NET" >/dev/null 2>&1 || true
  local cid; cid="$(python3 -c 'import base64,uuid;print(base64.urlsafe_b64encode(uuid.uuid4().bytes).decode().rstrip("="))')"
  for i in 1 2 3; do
    cat >"$W/kafka-$i.properties" <<PROPS
node.id=$i
process.roles=broker,controller
listeners=SSL://:9092,CONTROLLER://:9093
advertised.listeners=SSL://kafka-$i:9092
listener.security.protocol.map=CONTROLLER:PLAINTEXT,SSL:SSL
inter.broker.listener.name=SSL
controller.listener.names=CONTROLLER
controller.quorum.voters=1@kafka-1:9093,2@kafka-2:9093,3@kafka-3:9093
log.dirs=/tmp/kraft-logs
ssl.keystore.type=PEM
ssl.keystore.location=/certs/kafka-$i.pem
ssl.truststore.type=PEM
ssl.truststore.location=/certs/ca.crt
ssl.client.auth=required
ssl.endpoint.identification.algorithm=
offsets.topic.replication.factor=3
transaction.state.log.replication.factor=3
transaction.state.log.min.isr=2
min.insync.replicas=2
auto.create.topics.enable=false
PROPS
    chmod 644 "$W/kafka-$i.properties"
    docker run -d --name "rig-kafka-$i" --hostname "kafka-$i" --network "$NET" --network-alias "kafka-$i" \
      -v "$W/certs:/certs:ro" -v "$W/kafka-$i.properties:/rig/server.properties:ro" -e KAFKA_HEAP_OPTS="-Xms512m -Xmx512m" \
      --entrypoint bash "$KAFKA_IMG" -c "/opt/kafka/bin/kafka-storage.sh format --ignore-formatted -t $cid -c /rig/server.properties >/dev/null && exec /opt/kafka/bin/kafka-server-start.sh /rig/server.properties" >/dev/null
  done
  for i in 1 2; do
    mkdir -p "$W/mgr-$i/spool" "$W/mgr-$i/data" "$W/mgr-$i/tls"; chmod 777 "$W/mgr-$i/spool" "$W/mgr-$i/data"
    : >"$W/mgr-$i/spool/siem-queue.log"; chmod 666 "$W/mgr-$i/spool/siem-queue.log"   # exists before logcollector starts, as on a node
    docker run -d --name "rig-mgr-$i" --network "$NET" -e INDEXER_URL=https://127.0.0.1:9200 \
      -e FILEBEAT_SSL_VERIFICATION_MODE=none -v "$W/mgr-$i/spool:/var/ossec/logs/siem-queue" "$WAZUH_IMG" >/dev/null
  done
  printf 'security.protocol=SSL\nssl.keystore.type=PEM\nssl.keystore.location=/certs/sender.pem\nssl.truststore.type=PEM\nssl.truststore.location=/certs/ca.crt\nssl.endpoint.identification.algorithm=\n' >"$W/certs/client.properties"
  echo "Waiting for Kafka and the managers..."
  local _i
  for _i in $(seq 1 60); do
    docker exec rig-kafka-1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka-1:9092 \
      --command-config /certs/client.properties --list >/dev/null 2>&1 && break; sleep 5
  done
  # Same topic settings as the kafka role
  docker exec rig-kafka-1 /opt/kafka/bin/kafka-topics.sh --bootstrap-server kafka-1:9092 --command-config /certs/client.properties \
    --create --if-not-exists --topic siem-logs --partitions 12 --replication-factor 3 \
    --config min.insync.replicas=2 --config retention.ms=604800000 --config compression.type=producer
  for i in 1 2; do
    for _i in $(seq 1 60); do grep 'wazuh-analysisd is running' >/dev/null <<<"$(docker exec "rig-mgr-$i" /var/ossec/bin/wazuh-control status 2>/dev/null || true)" && break; sleep 5; done
    # Same spool reader as the wazuh-server role (s_queue_consumer); the rate is set by the pacer
    docker exec "rig-mgr-$i" bash -c "cat >>/var/ossec/etc/ossec.conf <<'X'
<ossec_config>
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/ossec/logs/siem-queue/siem-queue.log</location>
    <only-future-events>no</only-future-events>
  </localfile>
</ossec_config>
X
sed -i '/^logcollector.max_lines=/d; /^logcollector.queue_size=/d' /var/ossec/etc/local_internal_options.conf
echo logcollector.queue_size=220000 >>/var/ossec/etc/local_internal_options.conf
/var/ossec/bin/wazuh-control restart >/dev/null 2>&1"
    cp "$W/certs/mgr-$i.crt" "$W/mgr-$i/tls/node.crt"; cp "$W/certs/mgr-$i.key" "$W/mgr-$i/tls/node.key"; cp "$W/certs/ca.crt" "$W/mgr-$i/tls/ca.crt"
    bash -c "set -e; ext_on() { return 1; }; $(cat "$ROOT/node/lib/vector.sh"); vector_consumer_yaml 'kafka-1:9092,kafka-2:9092,kafka-3:9092' /var/ossec/logs/siem-queue" \
      >"$W/mgr-$i/vector.yaml"
    chmod -R a+rX "$W/mgr-$i"
    pacer "$i"
    docker run -d --name "rig-cons-$i" --network "container:rig-mgr-$i" -v "$W/mgr-$i/vector.yaml:/etc/vector/vector.yaml:ro" \
      -v "$W/mgr-$i/tls:/etc/vector/tls:ro" -v "$W/mgr-$i/data:/var/lib/vector" -v "$W/mgr-$i/spool:/var/ossec/logs/siem-queue" \
      "$VECTOR_IMG" --config /etc/vector/vector.yaml >/dev/null
  done
  # Forwarders: Vector from the role's generator (Kafka path: they only fill the queue)
  for i in 1 2; do
    mkdir -p "$W/fwd-$i/tls" "$W/fwd-$i/data"
    cp "$W/certs/fwd-$i.crt" "$W/fwd-$i/tls/node.crt"; cp "$W/certs/fwd-$i.key" "$W/fwd-$i/tls/node.key"; cp "$W/certs/ca.crt" "$W/fwd-$i/tls/ca.crt"
    bash -c "set -e; ext_on() { return 1; }; $(cat "$ROOT/node/lib/vector.sh"); $(sed -n '/^buffer_yaml()/,/^}/p;/^tls_yaml()/,/^}/p;/^vector_yaml()/,/^}/p' "$ROOT/node/roles/log-pipeline.sh"); vector_yaml kafka 'kafka-1:9092,kafka-2:9092,kafka-3:9092' 0 2" \
      >"$W/fwd-$i/vector.yaml"
    chmod -R a+rX "$W/fwd-$i"; chmod 777 "$W/fwd-$i/data"
    docker run -d --name "rig-fwd-$i" --network "$NET" --network-alias "fwd-$i" \
      -v "$W/fwd-$i/vector.yaml:/etc/vector/vector.yaml:ro" -v "$W/fwd-$i/tls:/etc/vector/tls:ro" \
      -v "$W/fwd-$i/data:/var/lib/vector" "$VECTOR_IMG" --config /etc/vector/vector.yaml >/dev/null
  done
  sleep 10
  docker ps --filter name=rig- --format '{{.Names}} {{.Status}}'
}

send() { # send N RATE: numbered sshd lines, spread over both forwarders, TLS with a client certificate
  python3 - "$1" "${2:-0}" "$(ip_of rig-fwd-1)" "$(ip_of rig-fwd-2)" "$W/certs" "${RUN:-r$(date +%s)}" <<'PY'
import socket, ssl, sys, time, threading
n, rate, hosts, cdir, run = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3:5], sys.argv[5], sys.argv[6]
ctx = ssl.create_default_context(cafile=f"{cdir}/ca.crt"); ctx.check_hostname = False
ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)   # the throwaway rig CA has no key usage extension
ctx.load_cert_chain(f"{cdir}/sender.crt", f"{cdir}/sender.key")
def worker(k, start, stop):
    s = ctx.wrap_socket(socket.create_connection((hosts[k % 2], 6514)))
    t0 = time.time(); per = rate / 2 if rate else 0; i = start
    while i < stop:
        j = min(stop, i + 200)
        s.sendall("".join(f"Dec 22 04:00:00 host{x % 50} sshd[{1000 + x % 9000}]: Failed password for invalid user {run}-{x} from 198.51.100.{x % 250} port 40000 ssh2\n" for x in range(i, j)).encode())
        i = j
        if per:
            ahead = (i - start) / per - (time.time() - t0)
            if ahead > 0: time.sleep(ahead)
    s.close()
t0 = time.time(); half = n // 2
ts = [threading.Thread(target=worker, args=(0, 0, half)), threading.Thread(target=worker, args=(1, half, n))]
[t.start() for t in ts]; [t.join() for t in ts]
dt = time.time() - t0
print(f"sent {n} events of run {run} in {dt:.1f}s ({n / dt:.0f}/s)")
PY
}

count() { # count [RUN]: unique delivered events of a run, spool lines, manager counters, Kafka lag
  local run="${1:-}" i
  for i in 1 2; do docker exec "rig-mgr-$i" bash -c "grep -o 'invalid user ${run}[^ ]*' /var/ossec/logs/alerts/alerts.log 2>/dev/null" || true; done \
    | sort -u | wc -l | sed 's/^/delivered unique: /'
  for i in 1 2; do cat "$W/mgr-$i/spool/"*.log 2>/dev/null; done | grep -c "invalid user ${run}" | sed 's/^/in spool: /'
  for i in 1 2; do
    docker exec "rig-mgr-$i" grep -E "^(events_received|events_dropped)=" /var/ossec/var/run/wazuh-analysisd.state 2>/dev/null \
      | tr -d "'" | tr '\n' ' ' | sed "s/^/manager-$i: /"; echo
  done
  lag
}
lag() {
  docker exec rig-kafka-1 /opt/kafka/bin/kafka-consumer-groups.sh --bootstrap-server kafka-1:9092 --command-config /certs/client.properties \
    --describe --group siem-managers 2>/dev/null | awk 'NR>1 && $6 ~ /^[0-9]+$/ {lag += $6} END {print "kafka lag: " lag+0}'
}

pacer() { # pacer N: (re)start siem-spool-pacer inside manager N, as the wazuh-server role runs it
  docker cp "$ROOT/node/lib/spool-pacer.py" "rig-mgr-$1:/usr/local/sbin/siem-spool-pacer" >/dev/null
  docker exec "rig-mgr-$1" pkill -f siem-spool-pacer >/dev/null 2>&1 || true
  docker exec -d -e PACER_EPS="$MANAGER_MAX_EPS" -e SPOOL_FILE=/var/ossec/logs/siem-queue/siem-queue.log -e SPOOL_ROTATE_MB="${SPOOL_ROTATE_MB:-1024}" \
    "rig-mgr-$1" bash -c "python3 /usr/local/sbin/siem-spool-pacer >>/var/ossec/logs/siem-spool-pacer.log 2>&1"
  sleep 2
}

down() {
  docker ps -aq --filter name=rig- | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}

case "${1:-}" in
  up) up ;; pacer) pacer "${2:?N}" ;; send) send "${2:?N}" "${3:-0}" ;; count) count "${2:-}" ;; lag) lag ;; down) down ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
