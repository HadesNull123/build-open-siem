#!/usr/bin/env bash
# Load and failure tests on the queued pipeline (run tests/pipeline-rig.sh up first).
#   ramp     : 30 s at increasing rates; time for the backlog to drain after each step, drops
#   burst N  : N events as fast as possible; ingest rate into the queue, drain time, processing rate
#   kill-manager | kill-broker | kill-forwarder : a failure during a burst, then the count
# Every event is a numbered sshd line; "delivered" counts unique events that raised an alert on a manager.
set -uo pipefail
R="$(cd "$(dirname "$0")" && pwd)/pipeline-rig.sh"
delivered() { bash "$R" count "$1" | awk '/delivered/{print $3}'; }
drops() { # analysis engine drops + logcollector drops on the spool, both managers
  local i t=0 x
  for i in 1 2; do
    x="$(docker exec "rig-mgr-$i" grep -E "^events_dropped=" /var/ossec/var/run/wazuh-analysisd.state 2>/dev/null | tr -dc 0-9)"; t=$((t + ${x:-0}))
    x="$(docker exec "rig-mgr-$i" python3 -c "import json;d=json.load(open('/var/ossec/var/run/wazuh-logcollector.state'));print(sum(t['drops'] for f in d['global']['files'] if 'siem-2' in f['location'] for t in f['targets']))" 2>/dev/null)"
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
  docker start "rig-cons-$1" >/dev/null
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
  *) sed -n '2,7p' "$0"; exit 2 ;;
esac
