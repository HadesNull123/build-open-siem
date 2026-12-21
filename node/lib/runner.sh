#!/usr/bin/env bash
# Chạy các bước của từng vai trò, ghi nhận tiến độ lên máy chủ chung.
#
# Mỗi file roles/<vai trò>.sh khai báo:
#   STEPS=(buoc1 buoc2 ...)      danh sách bước theo thứ tự
#   s_buoc1() { ... }            một hàm cho mỗi bước (chạy với set -e)
#   role_health() { hc ...; }    các kiểm tra sức khoẻ của vai trò
# Bước đã xong được đánh dấu trong $SIEM_STATE/<vai trò>/<bước>.done nên chạy lại sẽ bỏ qua,
# trừ khi dùng --force hoặc bước tự kiểm tra lại (hàm s_* phải tự an toàn khi chạy lại).

# shellcheck disable=SC2154,SC2034
run_role() {
  local role="$1" file="$SIEM_HOME/bundle/roles/$1.sh"
  [[ -f "$file" ]] || die "Không có script cho vai trò $role"
  mkdir -p "$SIEM_STATE/$role" "$SIEM_LOG_DIR"
  local log="$SIEM_LOG_DIR/$role.log"
  (
    CUR_ROLE="$role"
    # shellcheck source=/dev/null
    source "$file"
    local total=${#STEPS[@]} i=0 step rc
    say "==== Vai trò ${role} ($(role_name "$role")): ${total} bước, nhật ký: $log"
    report_state "$role" installing "${STEPS[0]}" 0 "Bắt đầu cài vai trò $role"
    for step in "${STEPS[@]}"; do
      i=$((i + 1))
      CUR_STEP="$step"; CUR_PROGRESS=$(( (i - 1) * 100 / (total + 1) ))
      local marker="$SIEM_STATE/$role/$step.done"
      if [[ -f "$marker" && "${SIEM_FORCE:-0}" != 1 ]]; then
        say "  [$i/$total] $step: đã xong từ lần trước, bỏ qua"
        continue
      fi
      say "  [$i/$total] $step ..."
      report_state "$role" installing "$step" "$CUR_PROGRESS" "Bước $i/$total: $step"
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
        err "Bước $step của $role lỗi (mã $rc). 40 dòng cuối nhật ký:"
        printf '%s\n' "$tailtxt" >&2
        report_state "$role" failed "$step" "$CUR_PROGRESS" \
          "Bước $step lỗi (mã $rc). Cuối nhật ký:"$'\n'"$tailtxt" error
        exit "$rc"
      fi
      date -u +%FT%TZ >"$marker"
      ok "  [$i/$total] $step xong"
      report_state "$role" installing "$step" $(( i * 100 / (total + 1) )) "Xong bước $step" ok
    done
    report_state "$role" installed "health" 95 "Đã cài xong $role, đang kiểm tra sức khoẻ" ok
  ) || return $?
  if ! run_health "$role"; then
    warn "Vai trò $role chưa đạt hết kiểm tra; sẽ kiểm tra lại trong lúc chờ cụm"
  fi
  return 0
}

# Chạy kiểm tra sức khoẻ của một vai trò và gửi kết quả. Trả 0 nếu đạt hết.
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
  api_json POST "/api/v1/nodes/${NODE_ID}/health" "$body" >/dev/null 2>&1 || warn "Không gửi được kết quả kiểm tra"
  [[ "$allok" == 1 ]]
}

# Chờ toàn cụm đạt. Trong lúc chờ, chạy lại kiểm tra sức khoẻ mỗi phút để máy chủ chung
# thấy trạng thái mới nhất (ví dụ indexer chuyển sang green khi đủ node).
wait_cluster_complete() {
  local timeout="${SIEM_WAIT_TIMEOUT:-21600}" start state last_hc=0 f missing
  start=$(date +%s)
  f="$(mktemp)"
  say "Chờ toàn cụm đạt (máy chủ chung xác nhận từng node). Ctrl+C để thoát, chạy lại sẽ tiếp tục."
  while :; do
    if cluster_json >"$f" 2>/dev/null; then
      state="$(json_get "$f" "d['state']")"
      missing="$(json_get "$f" "', '.join(d['missing'])")"
      if [[ "$state" == COMPLETE ]]; then
        rm -f "$f"; ok "Máy chủ chung xác nhận: toàn cụm đã đạt"; return 0
      fi
      say "Trạng thái cụm: $state${missing:+ (còn thiếu: $missing)}"
    else
      warn "Không liên lạc được máy chủ chung, thử lại"
    fi
    if (( $(date +%s) - last_hc >= ${SIEM_HC_INTERVAL:-60} )); then
      local r
      for r in "${MY_ROLES[@]}"; do HC_LOG=0 run_health "$r" >/dev/null 2>&1 || true; done
      last_hc=$(date +%s)
    fi
    (( $(date +%s) - start > timeout )) && { rm -f "$f"; err "Hết thời gian chờ cụm"; return 1; }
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
  # Bỏ token: từ đây node không còn gọi máy chủ chung
  python3 - "$SIEM_ETC/node.json" <<'PY'
import json, sys
p = sys.argv[1]
d = json.load(open(p))
d.pop("node_token", None)
d["finalized"] = True
json.dump(d, open(p, "w"), indent=2)
PY
  rm -f "$SIEM_ETC/node.env"
  ok "Hoàn tất. Thông tin cụm lưu ở $SIEM_ETC/inventory.json; máy này không còn phụ thuộc máy chủ chung."
}
