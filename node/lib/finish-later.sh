#!/usr/bin/env bash
# Run by the siem-finish timer on a node installed with --no-wait (remote install): reports the health checks
# to the bootstrap server until the whole cluster passes, then finalizes the node (drops its token, keeps the
# inventory) and removes the timer. After 7 days without a complete cluster it removes itself anyway, so no
# node keeps calling a bootstrap server that was deleted.
set -uo pipefail
SIEM_PREFIX="${SIEM_PREFIX:-}"
SIEM_ETC="${SIEM_PREFIX}/etc/siem-installer"
SIEM_HOME="${SIEM_PREFIX}/opt/siem-installer"
# shellcheck source=/dev/null
. "$SIEM_ETC/node.env" 2>/dev/null || { systemctl disable --now siem-finish.timer >/dev/null 2>&1; exit 0; }
export BOOT_URL NODE_ID NODE_TOKEN SIEM_CA="$SIEM_ETC/bootstrap-ca.crt"
# shellcheck source=common.sh
source "$SIEM_HOME/bundle/lib/common.sh"
# shellcheck source=ha.sh
source "$SIEM_HOME/bundle/lib/ha.sh"
# shellcheck source=runner.sh
source "$SIEM_HOME/bundle/lib/runner.sh"
# shellcheck source=../versions.env
source "$SIEM_HOME/bundle/versions.env"

remove_timer() {
  systemctl disable --now siem-finish.timer >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/siem-finish.timer /etc/systemd/system/siem-finish.service
  systemctl daemon-reload >/dev/null 2>&1 || true
}
started="$(stat -c %Y /etc/systemd/system/siem-finish.timer 2>/dev/null || date +%s)"
if (( $(date +%s) - started > 7 * 86400 )); then
  warn "The cluster did not complete within 7 days: dropping the node token and stopping the reports"
  python3 - "$SIEM_ETC/node.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p)); d.pop("node_token", None); json.dump(d, open(p, "w"), indent=2)
PY
  rm -f "$SIEM_ETC/node.env"; remove_timer; exit 0
fi
mapfile -t MY_ROLES < <(json_get "$SIEM_ETC/node.json" "chr(10).join(d['order'])")
for r in "${MY_ROLES[@]}"; do HC_LOG=0 run_health "$r" >/dev/null 2>&1 || true; done
state="$(cluster_json 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["state"])' 2>/dev/null)"
if [[ "$state" == COMPLETE ]]; then
  finalize_node
  remove_timer
fi
