#!/usr/bin/env bash
# Load and failure tests on the queued pipeline (run tests/pipeline-rig.sh up first).
#   ramp     : 30 s at increasing rates; time for the backlog to drain after each step, drops
#   burst N  : N events as fast as possible; ingest rate into the queue, drain time, processing rate
#   kill-manager | kill-broker | kill-forwarder : a failure during a burst, then the count
#   soak RATE MINUTES : steady load; every minute: lag, drops, spool and memory per container; then the count
#   restart-all N    : N events into the forwarders, then every container restarted during the drain
# Every event is a numbered sshd line; "delivered" counts unique events that raised an alert on a manager.
set -uo pipefail
R="$(cd "$(dirname "$0")" && pwd)/pipeline-rig.sh"
delivered() { bash "$R" count "$1" | awk '/delivered/{print $3}'; }
drops() { # analysis engine drops + logcollector drops on the spool, both managers
  local i t=0 x
  for i in 1 2; do
    x="$(docker exec "rig-mgr-$i" grep -E "^events_dropped=" /var/ossec/var/run/wazuh-analysisd.state 2>/dev/null | tr -dc 0-9)"; t=$((t + ${x:-0}))
    x="$(docker exec "rig-mgr-$i" python3 -c "import json;d=json.load(open('/var/ossec/var/run/wazuh-logcollector.state'));print(sum(t['drops'] for f in d['global']['files'] if 'siem-queue' in f['location'] for t in f['targets']))" 2>/dev/null)"
    t=$((t + ${x:-0}))
  done
  echo "$t"
}
wait_all() { # wait_all RUN N TIMEOUT: seconds until N delivered (or the timeout)
  local start now d
  start=$(date +%s)
  while :; do
    d="$(delivered "$1")"; now=$(date +%s)
    if [[ "$d" -ge "$2" ]]; then echo $((now - start)); return 0; fi
    if (( now - start > $3 )); then echo "timeout($d/$2)"; return 1; fi
    sleep 3
  done
}
restart_mgr() { # the logcollector counters restart from 0 with the manager
  docker start "rig-mgr-$1" >/dev/null; sleep 20; docker exec "rig-mgr-$1" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1
  bash "$R" pacer "$1"; docker start "rig-cons-$1" >/dev/null
}

case "${1:-}" in
  ramp)
    echo "| Offered rate (events/s, 30 s) | Sent at | Drain after the send | Drops | Delivered |"
    echo "|---|---|---|---|---|"
    for rate in ${RATES:-1000 3000 6000 9000 12000}; do
      run="ramp$rate-$RANDOM"; n=$((rate * 30)); d0="$(drops)"
      sent="$(RUN=$run bash "$R" send "$n" "$rate" | grep -o '([0-9]*/s)')"
      t="$(wait_all "$run" "$n" 900)"
      echo "| $rate | ${sent//[()]/} | ${t} s | $(( $(drops) - d0 )) | $(delivered "$run")/$n |"
    done ;;
  burst)
    n="${2:-300000}"; run="burst-$RANDOM"; d0="$(drops)"; t0=$(date +%s)
    sent="$(RUN=$run bash "$R" send "$n" 0)"; t1=$(date +%s)
    echo "$sent"; echo "lag right after the burst: $(bash "$R" lag)"
    t="$(wait_all "$run" "$n" 1800)"
    total=$(( $(date +%s) - t0 ))
    echo "burst $n: queued in $((t1 - t0)) s, fully processed $total s after the start (drain $t s after the send), drops $(( $(drops) - d0 )), processing rate about $(( n / (total > 0 ? total : 1) )) events/s, delivered $(delivered "$run")/$n" ;;
  kill-manager)
    n="${2:-200000}"; run="km-$RANDOM"
    RUN=$run bash "$R" send "$n" 0 >/dev/null; sleep 5
    echo "killing manager 2 and its consumer during the drain (delivered so far $(delivered "$run"))"
    docker kill rig-mgr-2 rig-cons-2 >/dev/null; sleep 60
    echo "after 60 s down: delivered $(delivered "$run"), $(bash "$R" lag)"
    restart_mgr 2
    t="$(wait_all "$run" "$n" 1800)"; echo "kill-manager: delivered $(delivered "$run")/$n, all in ${t} s after the restart" ;;
  kill-broker)
    n="${2:-100000}"; run="kb-$RANDOM"
    (RUN=$run bash "$R" send "$n" 4000 >/dev/null) & s=$!
    sleep 8; echo "killing broker kafka-3 while sending"; docker kill rig-kafka-3 >/dev/null
    wait $s; echo "send finished with kafka-3 down: delivered $(delivered "$run")"
    t="$(wait_all "$run" "$n" 900)"; echo "kill-broker (still down): delivered $(delivered "$run")/$n in ${t} s"
    docker start rig-kafka-3 >/dev/null ;;
  kill-forwarder)
    n="${2:-60000}"; run="kf-$RANDOM"
    (RUN=$run bash "$R" send "$n" 2000 >/dev/null 2>&1) & s=$!
    sleep 10; echo "killing forwarder fwd-1 while it receives"; docker kill rig-fwd-1 >/dev/null
    sleep 5; docker start rig-fwd-1 >/dev/null; wait $s
    sleep 60; d="$(delivered "$run")"
    echo "kill-forwarder: delivered $d/$n (the test sender does not fail over; rsyslog on real nodes sends to the next forwarder and keeps its own disk queue)" ;;
  soak)
    rate="${2:-3000}"; mins="${3:-30}"; n=$((rate * 60 * mins)); run="soak-$RANDOM"; d0="$(drops)"
    started="$(docker ps --filter name=rig- --format '{{.Names}}' | sort | xargs docker inspect --format '{{.Name}} {{.State.StartedAt}}')"
    (RUN=$run bash "$R" send "$n" "$rate" >/tmp/soak-send.log 2>&1) & s=$!
    echo "elapsed min | kafka lag | Wazuh drops | spool MB (mgr-1, mgr-2) | memory MiB (kafka-1, fwd-1, cons-1, mgr-1)"
    t0=$SECONDS
    while kill -0 "$s" 2>/dev/null; do
      sleep 60
      sp="$(for i in 1 2; do du -sm "${RIG_DIR:-/tmp/bos-rig}/mgr-$i/spool" 2>/dev/null | cut -f1; done | paste -sd, -)"
      mem="$(docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' rig-kafka-1 rig-fwd-1 rig-cons-1 rig-mgr-1 \
             | awk '{v=$2; if (v ~ /GiB/) {sub("GiB","",v); v*=1024} else sub("MiB","",v); printf "%s%d", (NR>1?",":""), v}')"
      echo "$(( (SECONDS - t0) / 60 )) | $(bash "$R" lag | awk '{print $3}') | $(( $(drops) - d0 )) | $sp | $mem"
    done
    cat /tmp/soak-send.log
    t="$(wait_all "$run" "$n" 1800)"
    now="$(docker ps --filter name=rig- --format '{{.Names}}' | sort | xargs docker inspect --format '{{.Name}} {{.State.StartedAt}}')"
    [[ "$started" == "$now" ]] && echo "no container restarted during the soak" || echo "a container restarted during the soak"
    echo "soak $rate/s for $mins min: delivered $(delivered "$run")/$n, drained ${t} s after the send, Wazuh drops $(( $(drops) - d0 ))" ;;
  restart-all)
    n="${2:-60000}"; run="ra-$RANDOM"
    RUN=$run bash "$R" send "$n" 0 >/dev/null; sleep 3
    echo "sent $n; restarting every container during the drain (delivered so far $(delivered "$run"))"
    docker ps --filter name=rig- --format '{{.Names}}' | xargs docker restart >/dev/null
    sleep 25; for i in 1 2; do docker exec "rig-mgr-$i" /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
      bash "$R" pacer "$i"; docker restart "rig-cons-$i" >/dev/null; done   # systemd starts these on a node
    t="$(wait_all "$run" "$n" 1800)"; echo "restart-all: delivered $(delivered "$run")/$n, all in ${t} s after the restart" ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
