#!/usr/bin/env bash
# Runs the steps of each role and reports progress to the bootstrap server.
#
# Each roles/<role>.sh file declares:
#   STEPS=(step1 step2 ...)      ordered list of steps
#   s_step1() { ... }            one function per step (runs with set -e)
#   role_health() { hc ...; }    the health checks of the role
#   REFRESH_STEPS=(...)          optional: steps that depend on the other machines of the cluster; install.sh
#                                --refresh runs them again (machines added later, new modules to wire in)
# A finished step is marked in $SIEM_STATE/<role>/<step>.done so a re-run skips it,
# unless --force is used or the step checks itself again (s_* functions must be safe to re-run).

# shellcheck disable=SC2154,SC2034
run_role() {
  local role="$1" file="$SIEM_HOME/bundle/roles/$1.sh"
  [[ -f "$file" ]] || die "No script for role $role"
  mkdir -p "$SIEM_STATE/$role" "$SIEM_LOG_DIR"
  local log="$SIEM_LOG_DIR/$role.log"
  (
    CUR_ROLE="$role"
    # shellcheck source=/dev/null
    source "$file"
    local total=${#STEPS[@]} i=0 step rc
    if [[ "${SIEM_REFRESH:-0}" == 1 ]]; then
      for step in "${REFRESH_STEPS[@]}"; do rm -f "$SIEM_STATE/$role/$step.done"; done
    fi
    say "==== Role ${role} ($(role_name "$role")): ${total} steps, log: $log"
    report_state "$role" installing "${STEPS[0]}" 0 "Starting role $role"
    for step in "${STEPS[@]}"; do
      i=$((i + 1))
      CUR_STEP="$step"; CUR_PROGRESS=$(( (i - 1) * 100 / (total + 1) ))
      local marker="$SIEM_STATE/$role/$step.done"
      if [[ -f "$marker" && "${SIEM_FORCE:-0}" != 1 ]]; then
        say "  [$i/$total] $step: already done on a previous run, skipped"
        continue
      fi
      say "  [$i/$total] $step ..."
      report_state "$role" installing "$step" "$CUR_PROGRESS" "Step $i/$total: $step"
      echo "===== $(date -u +%FT%TZ) $role/$step =====" >>"$log"
      set +e
      if [[ "${SIEM_VERBOSE:-0}" == 1 ]]; then
        ( set -Eeuo pipefail; "s_$step" ) 2>&1 | tee -a "$log"
        rc=${PIPESTATUS[0]}
      else
        ( set -Eeuo pipefail; "s_$step" ) >>"$log" 2>&1
        rc=$?
      fi
      set -e
      if ((rc != 0)); then
        local tailtxt; tailtxt="$(tail -n 40 "$log")"
        err "Step $step of $role failed (exit $rc). Last 40 log lines:"
        printf '%s\n' "$tailtxt" >&2
        report_state "$role" failed "$step" "$CUR_PROGRESS" \
          "Step $step failed (exit $rc). End of log:"$'\n'"$tailtxt" error
        exit "$rc"
      fi
      date -u +%FT%TZ >"$marker"
      ok "  [$i/$total] $step done"
      report_state "$role" installing "$step" $(( i * 100 / (total + 1) )) "Step $step done" ok
    done
    report_state "$role" installed "health" 95 "Role $role installed, running health checks" ok
  ) || return $?
  if ! run_health "$role"; then
    warn "Role $role has failing checks; they will be re-run while waiting for the cluster"
  fi
  return 0
}

# Run the health checks of a role and send the results. Returns 0 if all pass.
run_health() {
  local role="$1" file="$SIEM_HOME/bundle/roles/$1.sh"
  HC_FILE="$(mktemp)"
  (
    CUR_ROLE="$role"; CUR_STEP=health
    # shellcheck source=/dev/null
    source "$file"
    role_health
  ) 2>&1 | sed 's/^/    /' >&2 || true
  local body
  body="$(python3 -c 'import json,sys
checks=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
print(json.dumps({"role":sys.argv[2],"checks":checks,"log":sys.argv[3]=="1"}))' "$HC_FILE" "$role" "${HC_LOG:-1}")"
  local allok
  allok="$(python3 -c 'import json,sys;c=[json.loads(l) for l in open(sys.argv[1]) if l.strip()];print(int(bool(c) and all(x["ok"] for x in c)))' "$HC_FILE")"
  rm -f "$HC_FILE"
  api_json POST "/api/v1/nodes/${NODE_ID}/health" "$body" >/dev/null 2>&1 || warn "Could not send the check results"
  [[ "$allok" == 1 ]]
}

# Wait until the whole cluster passes. While waiting, re-run the health checks every minute so the
# bootstrap server sees the latest state (for example the indexer turns green once all nodes have joined).
wait_cluster_complete() {
  local timeout="${SIEM_WAIT_TIMEOUT:-21600}" start state last_hc=0 f missing
  start=$(date +%s)
  f="$(mktemp)"
  say "Waiting for the whole cluster to pass (the bootstrap server confirms every node). Ctrl+C to exit; re-running resumes."
  while :; do
    if cluster_json >"$f" 2>/dev/null; then
      state="$(json_get "$f" "d['state']")"
      missing="$(json_get "$f" "', '.join(d['missing'])")"
      if [[ "$state" == COMPLETE ]]; then
        rm -f "$f"; ok "Bootstrap server confirmed: the whole cluster passes"; return 0
      fi
      say "Cluster state: $state${missing:+ (missing: $missing)}"
    else
      warn "Cannot reach the bootstrap server, retrying"
    fi
    if (( $(date +%s) - last_hc >= ${SIEM_HC_INTERVAL:-60} )); then
      local r
      for r in "${MY_ROLES[@]}"; do HC_LOG=0 run_health "$r" >/dev/null 2>&1 || true; done
      last_hc=$(date +%s)
    fi
    (( $(date +%s) - start > timeout )) && { rm -f "$f"; err "Timed out waiting for the cluster"; return 1; }
    sleep 10
  done
}

finalize_node() {
  local f; f="$(mktemp)"
  if api GET /api/v1/inventory >"$f"; then
    install -m 600 "$f" "$SIEM_ETC/inventory.json"
  fi
  rm -f "$f"
  api_json POST "/api/v1/nodes/${NODE_ID}/finalized" '{}' >/dev/null 2>&1 || true
  # Drop the token: from now on this node never calls the bootstrap server again
  python3 - "$SIEM_ETC/node.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d.pop("node_token", None)
d["finalized"] = True
json.dump(d, open(p, "w"), indent=2)
PY
  rm -f "$SIEM_ETC/node.env"
  ok "Done. Cluster information is saved in $SIEM_ETC/inventory.json; this machine no longer depends on the bootstrap server."
}
