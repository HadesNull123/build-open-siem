#!/usr/bin/env bash
# Apache Kafka chế độ KRaft (không ZooKeeper), mỗi node vừa là broker vừa là controller.
# Mã hoá và xác thực hai chiều (mTLS) bằng chứng chỉ do CA của cụm cấp.
# Hai cách cài: native (tarball Apache + OpenJDK, mặc định) hoặc docker (image chính thức apache/kafka,
# chạy read-only, bỏ mọi capability, no-new-privileges theo CIS Docker Benchmark mục 5).
# shellcheck disable=SC2034
STEPS=(java download tls wait_peers configure format service quorum)

K_HOME=/opt/kafka
K_ETC=/etc/kafka
K_DATA=/var/lib/kafka/data
K_IMAGE="docker.io/apache/kafka:${KAFKA_VERSION}"
dmode() { [[ "$(json_get "$SIEM_ETC/node.json" "d.get('deploy_mode','native')")" == docker ]]; }
# Chạy công cụ Kafka/Java: native bằng user kafka, docker bằng container tạm dùng chung image
kafka_cmd() {
  if dmode; then
    docker run --rm --network host --user 1000:1000 -v "$K_ETC:$K_ETC:ro" -v /var/lib/kafka:/var/lib/kafka \
      "$K_IMAGE" "/opt/kafka/bin/$1" "${@:2}"
  else
    runuser -u kafka -- "$K_HOME/bin/$1" "${@:2}"
  fi
}
kt() { # keytool
  if dmode; then
    docker run --rm --user 0 -v "$K_ETC/ssl:$K_ETC/ssl" -v "$SIEM_TLS:$SIEM_TLS:ro" --entrypoint keytool "$K_IMAGE" "$@"
  else
    keytool "$@"
  fi
}

s_java() {
  if dmode; then
    install_docker
    docker pull -q "$K_IMAGE"
  else
    apt_install "$KAFKA_JAVA_PKG"
    java -version
  fi
}

s_download() {
  if dmode; then
    # Image chạy bằng uid 1000; tạo user hệ thống kafka trùng uid nếu còn trống để quyền file rõ ràng
    id kafka >/dev/null 2>&1 || useradd --system --uid 1000 --home-dir /var/lib/kafka --shell /usr/sbin/nologin kafka 2>/dev/null \
      || useradd --system --home-dir /var/lib/kafka --shell /usr/sbin/nologin kafka
    mkdir -p "$K_DATA" "$K_ETC/ssl"
    chown -R 1000:1000 /var/lib/kafka
    return 0
  fi
  id kafka >/dev/null 2>&1 || useradd --system --home-dir /var/lib/kafka --shell /usr/sbin/nologin kafka
  local dir="/opt/kafka_${KAFKA_SCALA}-${KAFKA_VERSION}"
  if [[ ! -x "$dir/bin/kafka-server-start.sh" ]]; then
    url_exists "$KAFKA_URL" || die "Không thấy $KAFKA_URL, sửa KAFKA_VERSION trong versions.env"
    download "$KAFKA_URL" /tmp/kafka.tgz "${KAFKA_URL}.sha512"
    tar xzf /tmp/kafka.tgz -C /opt
    rm -f /tmp/kafka.tgz
  fi
  ln -sfn "$dir" "$K_HOME"
  mkdir -p "$K_DATA" "$K_ETC/ssl" /var/log/kafka
  chown -R kafka:kafka "$K_DATA" /var/log/kafka "$dir"
}

s_tls() {
  ensure_node_cert
  local pw="$K_ETC/ssl/store.pass"
  [[ -s "$pw" ]] || (umask 077; openssl rand -hex 24 >"$pw")
  local p; p="$(cat "$pw")"
  openssl pkcs12 -export -name kafka -in "$SIEM_TLS/node.crt" -inkey "$SIEM_TLS/node.key" \
    -certfile "$SIEM_TLS/ca.crt" -out "$K_ETC/ssl/keystore.p12" -passout "file:$pw"
  rm -f "$K_ETC/ssl/truststore.p12"
  kt -importcert -noprompt -alias siem-ca -file "$SIEM_TLS/ca.crt" \
    -keystore "$K_ETC/ssl/truststore.p12" -storetype PKCS12 -storepass "$p"
  cat >"$K_ETC/client-ssl.properties" <<PROPS
security.protocol=SSL
ssl.keystore.type=PKCS12
ssl.keystore.location=$K_ETC/ssl/keystore.p12
ssl.keystore.password=$p
ssl.key.password=$p
ssl.truststore.type=PKCS12
ssl.truststore.location=$K_ETC/ssl/truststore.p12
ssl.truststore.password=$p
PROPS
  local owner=kafka:kafka; dmode && owner=1000:1000
  chown -R "$owner" "$K_ETC"; chmod 700 "$K_ETC/ssl"; chmod 600 "$K_ETC/ssl/"* "$K_ETC/client-ssl.properties"
}

s_wait_peers() {
  local n; n="$(planned_count kafka)"
  note "Chờ đủ $n node Kafka đăng ký để lập danh sách controller"
  wait_peers kafka "$n" . 7200
}

s_configure() {
  local n voters me ip rf isr p
  n="$(planned_count kafka)"
  voters="$(peers kafka | awk '{printf "%s%s@%s:9093", (NR>1?",":""), $1, $3}')"
  me="$(role_ordinal kafka)"
  ip="$(my_ip)"
  rf=$(( n >= 3 ? 3 : n )); isr=$(( rf >= 2 ? 2 : 1 ))
  p="$(cat "$K_ETC/ssl/store.pass")"
  cat >"$K_ETC/server.properties" <<PROPS
# Sinh bởi siem-installer
process.roles=broker,controller
node.id=$me
controller.quorum.voters=$voters
listeners=SSL://0.0.0.0:9092,CONTROLLER://0.0.0.0:9093
advertised.listeners=SSL://$ip:9092
listener.security.protocol.map=SSL:SSL,CONTROLLER:SSL
inter.broker.listener.name=SSL
controller.listener.names=CONTROLLER
ssl.keystore.type=PKCS12
ssl.keystore.location=$K_ETC/ssl/keystore.p12
ssl.keystore.password=$p
ssl.key.password=$p
ssl.truststore.type=PKCS12
ssl.truststore.location=$K_ETC/ssl/truststore.p12
ssl.truststore.password=$p
ssl.client.auth=required
log.dirs=$K_DATA
num.partitions=6
default.replication.factor=$rf
min.insync.replicas=$isr
offsets.topic.replication.factor=$rf
transaction.state.log.replication.factor=$rf
transaction.state.log.min.isr=$isr
# Giữ log 7 ngày để nạp lại sau sự cố (theo kế hoạch: 3 đến 7 ngày)
log.retention.hours=168
auto.create.topics.enable=false
PROPS
  local owner=kafka:kafka; dmode && owner=1000:1000
  chown "$owner" "$K_ETC/server.properties"; chmod 600 "$K_ETC/server.properties"
  local heap="-Xms1g -Xmx1g"
  local mem; mem=$(awk '/MemTotal/{print int($2/1024/1024)}' /proc/meminfo)
  ((mem >= 16)) && heap="-Xms6g -Xmx6g"
  ((mem >= 8 && mem < 16)) && heap="-Xms3g -Xmx3g"
  printf 'KAFKA_HEAP_OPTS="%s"\nLOG_DIR=/var/log/kafka\n' "$heap" >/etc/default/kafka
  publish_fact kafka_bootstrap "$ip:9092"
}

s_format() {
  if [[ -f "$K_DATA/meta.properties" ]]; then echo "Đã format từ trước"; return 0; fi
  local cid
  cid="$(kafka_cmd kafka-storage.sh random-uuid | tail -1)"
  kv_put kafka/cluster_id "$cid" create_only 2>/dev/null || true   # node nào ghi trước thì dùng giá trị đó
  cid="$(kv_get kafka/cluster_id)"
  kafka_cmd kafka-storage.sh format -t "$cid" -c "$K_ETC/server.properties"
}

s_service() {
  if dmode; then
    cat >/etc/systemd/system/kafka.service <<UNIT
[Unit]
Description=Apache Kafka (KRaft, docker) - siem-installer
After=docker.service network-online.target
Requires=docker.service
[Service]
EnvironmentFile=/etc/default/kafka
ExecStartPre=-/usr/bin/docker rm -f kafka
ExecStart=/usr/bin/docker run --rm --name kafka --network host --user 1000:1000 --read-only --tmpfs /tmp \
  --cap-drop ALL --security-opt no-new-privileges --pids-limit 4096 \
  -e KAFKA_HEAP_OPTS -e LOG_DIR=/var/lib/kafka/logs \
  -v $K_ETC:$K_ETC:ro -v /var/lib/kafka:/var/lib/kafka $K_IMAGE \
  /opt/kafka/bin/kafka-server-start.sh $K_ETC/server.properties
ExecStop=/usr/bin/docker stop kafka
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
    mkdir -p /var/lib/kafka/logs; chown 1000:1000 /var/lib/kafka/logs
    svc_start kafka
    wait_port 9092 180 || die "Kafka không mở cổng 9092, xem: docker logs kafka"
    kv_put "kafka/$(role_name kafka)/started" "$(date -u +%FT%TZ)"
    return 0
  fi
  cat >/etc/systemd/system/kafka.service <<UNIT
[Unit]
Description=Apache Kafka (KRaft) - siem-installer
After=network-online.target
Wants=network-online.target
[Service]
User=kafka
Group=kafka
EnvironmentFile=/etc/default/kafka
ExecStart=$K_HOME/bin/kafka-server-start.sh $K_ETC/server.properties
Restart=on-failure
LimitNOFILE=100000
TimeoutStopSec=120
[Install]
WantedBy=multi-user.target
UNIT
  svc_start kafka
  wait_port 9092 180 || die "Kafka không mở cổng 9092, xem /var/log/kafka/server.log"
  kv_put "kafka/$(role_name kafka)/started" "$(date -u +%FT%TZ)"
}

my_bootstrap() { echo "$(my_ip):9092"; }

s_quorum() {
  local n i
  n="$(planned_count kafka)"
  for i in $(seq 1 90); do
    if quorum_ok "$n" 2>/dev/null; then echo "Quorum đủ $n voter"; return 0; fi
    sleep 10
  done
  die "Quorum Kafka chưa đủ $n voter sau 15 phút"
}

quorum_ok() { # quorum_ok N
  local out
  out="$(kafka_cmd kafka-metadata-quorum.sh --bootstrap-server "$(my_bootstrap)" \
    --command-config "$K_ETC/client-ssl.properties" describe --status)" || return 1
  echo "$out" | grep -E 'LeaderId|CurrentVoters'
  grep -q 'LeaderId:' <<<"$out" && [[ "$(grep CurrentVoters <<<"$out" | grep -o '"id":' | wc -l)" == "$1" ]]
}
produce_consume() { # produce_consume RF
  local bs msg c="$K_ETC/client-ssl.properties"
  bs="$(my_bootstrap)"; msg="hc-$(date +%s)-$RANDOM"
  kafka_cmd kafka-topics.sh --bootstrap-server "$bs" --command-config "$c" --create --if-not-exists \
    --topic siem-healthcheck --partitions 1 --replication-factor "$1" >/dev/null || return 1
  echo "$msg" | if dmode; then
      docker run --rm -i --network host --user 1000:1000 -v "$K_ETC:$K_ETC:ro" "$K_IMAGE" \
        /opt/kafka/bin/kafka-console-producer.sh --bootstrap-server "$bs" --producer.config "$c" --topic siem-healthcheck
    else
      runuser -u kafka -- "$K_HOME/bin/kafka-console-producer.sh" --bootstrap-server "$bs" --producer.config "$c" --topic siem-healthcheck
    fi >/dev/null || return 1
  kafka_cmd kafka-console-consumer.sh --bootstrap-server "$bs" --consumer.config "$c" \
    --topic siem-healthcheck --from-beginning --timeout-ms 20000 2>/dev/null | grep -q "$msg"
}

role_health() {
  local n rf
  n="$(planned_count kafka)"; rf=$(( n >= 3 ? 3 : n ))
  hc_svc kafka
  hc_port 9092
  hc "broker trả lời qua TLS hai chiều" kafka_cmd kafka-broker-api-versions.sh --bootstrap-server "$(my_bootstrap)" \
    --command-config "$K_ETC/client-ssl.properties"
  hc "quorum KRaft có leader và đủ $n voter" quorum_ok "$n"
  hc "ghi và đọc thử topic siem-healthcheck qua mTLS (RF=$rf)" produce_consume "$rf"
}
