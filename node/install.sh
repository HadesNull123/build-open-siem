#!/usr/bin/env bash
# Script cài đặt node SIEM. Máy chủ chung (bootstrap) phát file này qua /install.sh
# hoặc xuất ra file riêng cho từng hệ thống từ trang web.
#
# Cách dùng:
#   sudo bash install.sh                       hỏi mật khẩu cài đặt rồi cho chọn vai trò
#   sudo bash install.sh --role kafka --yes    không hỏi (mật khẩu lấy từ SIEM_INSTALL_TOKEN hoặc
#                                              SIEM_INSTALL_TOKEN_FILE)
# Tuỳ chọn:
#   --role a,b       vai trò cài trên máy này (xem danh sách bằng --list)
#   --list           in các vai trò và số máy còn thiếu theo kế hoạch
#   --ip IP          IP mà các node khác dùng để gọi máy này (mặc định tự dò)
#   --hostname NAME  tên máy (mặc định hostname -s)
#   --yes            không hỏi xác nhận
#   --force          chạy lại cả những bước đã xong
#   --no-wait        cài xong vai trò thì thoát, không chờ cả cụm đạt
#   --verbose        hiện toàn bộ đầu ra của từng bước
#   --skip-os-check  cho chạy trên hệ điều hành chưa thử
#   --harden / --no-harden   hardening hệ điều hành theo CIS trước khi cài (mặc định: hỏi)
#   --cis-level 1|2  mức CIS (mặc định 1)
#   --ssh-key-only   tắt đăng nhập SSH bằng mật khẩu (chỉ khi máy đã có SSH key, tránh tự khoá)
#   --deploy-mode auto|native|docker   cài bằng gói hệ thống hay Docker (auto: theo vai trò)
#   --ship-logs yes|no   đẩy log của máy này về SIEM (mặc định yes; no = chỉ giữ log tại máy)
#   --forwarder NAME|direct   đi qua forwarder nào (vd vector-1); direct = thẳng về Wazuh (mặc định)
set -Eeuo pipefail
umask 022

BOOT_URL="__BOOT_URL__"
BOOT_PIN="__BOOT_PIN__"
CA_SHA256="__CA_SHA256__"
# Khi xuất script theo hệ thống, máy chủ chung điền danh sách vai trò được phép và chế độ
EXPORT_ROLES="__EXPORT_ROLES__"
EXPORT_MODE="__EXPORT_MODE__"
EXPORT_HARDEN="__EXPORT_HARDEN__"
EXPORT_CIS_LEVEL="__EXPORT_CIS_LEVEL__"
EXPORT_DEPLOY_MODE="__EXPORT_DEPLOY_MODE__"
EXPORT_SHIP_LOGS="__EXPORT_SHIP_LOGS__"
EXPORT_FORWARDER="__EXPORT_FORWARDER__"
[[ "$EXPORT_SHIP_LOGS" == "__EXPORT_""SHIP_LOGS__" ]] && EXPORT_SHIP_LOGS=ask
[[ "$EXPORT_FORWARDER" == "__EXPORT_""FORWARDER__" ]] && EXPORT_FORWARDER=ask
[[ "$EXPORT_HARDEN" == "__EXPORT_""HARDEN__" ]] && EXPORT_HARDEN=ask
[[ "$EXPORT_CIS_LEVEL" == "__EXPORT_""CIS_LEVEL__" ]] && EXPORT_CIS_LEVEL=1
[[ "$EXPORT_DEPLOY_MODE" == "__EXPORT_""DEPLOY_MODE__" ]] && EXPORT_DEPLOY_MODE=auto

ROLES_ARG="" YES=0 LIST=0 NO_WAIT=0 SKIP_OS=0 MY_IP="" MY_HOST=""
SIEM_FORCE=0 SIEM_VERBOSE=0
HARDEN="$EXPORT_HARDEN" CIS_LEVEL="$EXPORT_CIS_LEVEL" SSH_KEY_ONLY=0 DEPLOY_MODE="$EXPORT_DEPLOY_MODE"
SHIP_LOGS="$EXPORT_SHIP_LOGS" FORWARDER="$EXPORT_FORWARDER"
while (($#)); do
  case "$1" in
    --role|--roles) ROLES_ARG="$2"; shift ;;
    --list) LIST=1 ;;
    --ip) MY_IP="$2"; shift ;;
    --hostname) MY_HOST="$2"; shift ;;
    --yes|-y) YES=1 ;;
    --force) SIEM_FORCE=1 ;;
    --no-wait) NO_WAIT=1 ;;
    --verbose|-v) SIEM_VERBOSE=1 ;;
    --skip-os-check) SKIP_OS=1 ;;
    --harden) HARDEN=yes ;;
    --no-harden) HARDEN=no ;;
    --cis-level) CIS_LEVEL="$2"; shift ;;
    --ssh-key-only) SSH_KEY_ONLY=1 ;;
    --deploy-mode) DEPLOY_MODE="$2"; shift ;;
    --ship-logs) SHIP_LOGS="$2"; shift ;;
    --forwarder) FORWARDER="$2"; shift ;;
    -h|--help) sed -n '2,29p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "Tuỳ chọn không rõ: $1" >&2; exit 2 ;;
  esac
  shift
done
export SIEM_FORCE SIEM_VERBOSE

SIEM_PREFIX="${SIEM_PREFIX:-}"
SIEM_ETC="${SIEM_PREFIX}/etc/siem-installer"
SIEM_HOME="${SIEM_PREFIX}/opt/siem-installer"
SIEM_CA="$SIEM_ETC/bootstrap-ca.crt"

msg() { printf '%s\n' "$*" >&2; }
fail() { printf '\e[31m✘ %s\e[0m\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- kiểm tra máy
if [[ "$(id -u)" != 0 ]]; then
  fail "Script phải chạy bằng root: sudo bash $0 (cần quyền root để cài gói, tạo user dịch vụ, hardening)"
fi
[[ "$CIS_LEVEL" =~ ^[12]$ ]] || fail "--cis-level chỉ nhận 1 hoặc 2"
[[ "$DEPLOY_MODE" =~ ^(auto|native|docker)$ ]] || fail "--deploy-mode chỉ nhận auto, native, docker"
if [[ -r /etc/os-release ]]; then
  # shellcheck source=/dev/null
  . /etc/os-release
fi
OS_DESC="${PRETTY_NAME:-unknown}"
if [[ "${ID:-}" != ubuntu || ! "${VERSION_ID:-}" =~ ^(22\.04|24\.04)$ ]] && ((SKIP_OS == 0)); then
  fail "Bộ cài mới được viết cho Ubuntu 22.04/24.04 (máy này: $OS_DESC). Dùng --skip-os-check nếu muốn thử."
fi
need=()
for c in curl python3 tar sha256sum ss; do command -v "$c" >/dev/null 2>&1 || need+=("$c"); done
if ((${#need[@]})); then
  msg "Cài công cụ còn thiếu: ${need[*]}"
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl python3 tar coreutils iproute2 >/dev/null
fi

mkdir -p "$SIEM_ETC" "$SIEM_HOME"
chmod 700 "$SIEM_ETC"

# ------------------------------------------- tin cậy máy chủ chung (ghim khoá)
if [[ ! -s "$SIEM_CA" ]] || ! echo "$CA_SHA256  $SIEM_CA" | sha256sum -c --quiet - 2>/dev/null; then
  curl -fsS -k --pinnedpubkey "sha256//$BOOT_PIN" "$BOOT_URL/ca.crt" -o "$SIEM_CA.tmp" \
    || fail "Không kết nối được máy chủ chung $BOOT_URL hoặc khoá TLS không khớp (có thể bị giả mạo)"
  echo "$CA_SHA256  $SIEM_CA.tmp" | sha256sum -c --quiet - || fail "CA tải về không khớp mã kiểm tra"
  mv "$SIEM_CA.tmp" "$SIEM_CA"
fi

# ------------------------------------------------------------- nạp thư viện
extract_bundle() {
  local dest="$SIEM_HOME/bundle"
  rm -rf "$dest.new"; mkdir -p "$dest.new"
  if [[ "$EXPORT_MODE" != "__EXPORT_""MODE__" ]] && grep -q '^__SIEM_BUNDLE_BELOW__$' "$0" 2>/dev/null; then
    sed '1,/^__SIEM_BUNDLE_BELOW__$/d' "$0" | base64 -d | tar xz -C "$dest.new"
  else
    local hdr; hdr="$(mktemp)"
    curl -fsS --cacert "$SIEM_CA" -D "$hdr" -H "Authorization: Bearer $NODE_TOKEN" -H "X-Node-Id: $NODE_ID" \
      "$BOOT_URL/api/v1/bundle.tar.gz" -o "$SIEM_HOME/bundle.tgz" || fail "Không tải được bộ script"
    local want; want="$(tr -d '\r' <"$hdr" | awk -F': ' 'tolower($1)=="x-bundle-sha256"{print $2}')"
    rm -f "$hdr"
    echo "$want  $SIEM_HOME/bundle.tgz" | sha256sum -c --quiet - || fail "Bộ script tải về bị hỏng"
    tar xzf "$SIEM_HOME/bundle.tgz" -C "$dest.new"
  fi
  rm -rf "$dest"; mv "$dest.new" "$dest"
}

http_json() { # http_json METHOD PATH [JSON] (dùng mật khẩu cài đặt)
  local out code
  out="$(mktemp)"
  code="$(curl -sS -o "$out" -w '%{http_code}' --cacert "$SIEM_CA" -X "$1" \
    -H "X-Install-Token: $INSTALL_TOKEN" -H 'Content-Type: application/json' \
    ${3:+--data-binary "$3"} "$BOOT_URL$2")" || code=000
  cat "$out"; rm -f "$out"
  [[ "$code" == 2* ]] || { echo >&2; return 1; }
}
detail() { python3 -c 'import json,sys
try: print(json.load(sys.stdin).get("detail",""))
except Exception: pass'; }

# ----------------------------------------------- đăng ký hoặc dùng lại token
NODE_ID="" NODE_TOKEN=""
if [[ -f "$SIEM_ETC/node.env" ]]; then
  # shellcheck source=/dev/null
  . "$SIEM_ETC/node.env"
fi
[[ -n "$MY_HOST" ]] || MY_HOST="$(hostname -s)"
if [[ -z "$MY_IP" ]]; then
  MY_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')"
  [[ -n "$MY_IP" ]] || MY_IP="$(hostname -I | awk '{print $1}')"
fi

if [[ -z "$NODE_TOKEN" || -n "$ROLES_ARG" || "$LIST" == 1 ]]; then
  INSTALL_TOKEN="${SIEM_INSTALL_TOKEN:-}"
  if [[ -z "$INSTALL_TOKEN" && -n "${SIEM_INSTALL_TOKEN_FILE:-}" ]]; then
    INSTALL_TOKEN="$(tr -d ' \n\r' <"$SIEM_INSTALL_TOKEN_FILE")"
  fi
  if [[ -z "$INSTALL_TOKEN" ]]; then
    [[ -r /dev/tty ]] || fail "Cần mật khẩu cài đặt: đặt SIEM_INSTALL_TOKEN_FILE hoặc chạy ở terminal"
    read -r -s -p "Mật khẩu cài đặt (lấy từ người quản trị máy chủ chung): " INSTALL_TOKEN </dev/tty
    echo >&2
  fi
  PLAN="$(http_json GET /api/v1/plan)" || fail "Mật khẩu cài đặt sai hoặc máy chủ chung từ chối: $(detail <<<"$PLAN")"

  allowed="$EXPORT_ROLES"
  [[ "$allowed" == "__EXPORT_""ROLES__" ]] && allowed=""
  # Danh sách vai trò hiển thị: [số] id | đã đăng ký/kế hoạch | mô tả
  mapfile -t MENU < <(python3 -c 'import json,sys
d=json.loads(sys.argv[1]); allow=[x for x in sys.argv[2].split(",") if x]
for r in d["roles"]:
    if allow and r["id"] not in allow: continue
    if r["id"]=="wazuh-agent" or r["planned"]>0 or d["options"].get("allow_unplanned") or allow:
        print(r["id"], r["registered"], r["planned"], r["title"], sep="\t")' "$PLAN" "$allowed")
  ((${#MENU[@]})) || fail "Không có vai trò nào khả dụng trong kế hoạch"
  print_menu() {
    msg ""; msg "Cụm: $(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["cluster_name"])' "$PLAN")   máy này: $MY_HOST ($MY_IP, $OS_DESC)"
    msg "Các vai trò (đã đăng ký/kế hoạch):"
    local i=0 line id reg plan title mark
    for line in "${MENU[@]}"; do
      i=$((i + 1)); IFS=$'\t' read -r id reg plan title <<<"$line"
      mark=""; if ((plan > 0 && reg >= plan)); then mark=" (đủ)"; fi
      printf '  %2d) %-16s %s/%s%s  %s\n' "$i" "$id" "$reg" "${plan/#0/-}" "$mark" "$title" >&2
    done
    msg ""
  }
  if ((LIST)); then print_menu; exit 0; fi

  if [[ -z "$ROLES_ARG" && -n "$allowed" && "$EXPORT_MODE" != all ]]; then
    ROLES_ARG="$allowed"   # script xuất cho đúng hệ thống này
  fi
  if [[ -z "$ROLES_ARG" && -n "$NODE_TOKEN" ]]; then
    ROLES_ARG=""  # đã đăng ký từ trước, chạy lại với vai trò cũ
  elif [[ -z "$ROLES_ARG" ]]; then
    print_menu
    [[ -r /dev/tty ]] || fail "Chưa chọn vai trò: dùng --role"
    read -r -p "Chọn vai trò cho máy này (số hoặc tên, cách nhau dấu phẩy): " pick </dev/tty
    sel=()
    IFS=', ' read -r -a parts <<<"$pick"
    for p in "${parts[@]}"; do
      [[ -z "$p" ]] && continue
      if [[ "$p" =~ ^[0-9]+$ ]] && ((p >= 1 && p <= ${#MENU[@]})); then
        sel+=("$(cut -f1 <<<"${MENU[$((p - 1))]}")")
      else
        sel+=("$p")
      fi
    done
    ROLES_ARG="$(IFS=,; echo "${sel[*]}")"
  fi
  if [[ -n "$ROLES_ARG" ]]; then
    if [[ "$HARDEN" == ask ]]; then
      if ((YES)) || [[ ! -r /dev/tty ]]; then
        HARDEN=no; msg "Không hỏi được: bỏ qua hardening (dùng --harden để bật)"
      else
        msg ""
        msg "Hardening theo CIS Ubuntu Level $CIS_LEVEL trước khi cài: SSH, auditd, sysctl, tường lửa UFW (chỉ mở cổng"
        msg "vai trò cần), fail2ban, tự cập nhật bản vá, gỡ dịch vụ thừa. Có sao lưu và lệnh hoàn tác siem-hardening-undo."
        read -r -p "Áp dụng hardening cho máy này? (y/N) " a </dev/tty
        [[ "$a" =~ ^[yY] ]] && HARDEN=yes || HARDEN=no
      fi
    fi
    # Log của máy này: có đẩy về SIEM không, đi qua forwarder nào
    mapfile -t FWDS < <(python3 -c 'import json,sys;print("\n".join(json.loads(sys.argv[1]).get("forwarders",[])))' "$PLAN" | grep .)
    if [[ "$SHIP_LOGS" == ask ]]; then
      if ((YES)) || [[ ! -r /dev/tty ]]; then SHIP_LOGS=yes; else
        read -r -p "Đẩy log của máy này về SIEM? (Y/n) " a </dev/tty
        [[ "$a" =~ ^[nN] ]] && SHIP_LOGS=no || SHIP_LOGS=yes
      fi
    fi
    if [[ "$SHIP_LOGS" == yes && "$FORWARDER" == ask ]]; then
      FORWARDER=direct
      if ((${#FWDS[@]})) && ((YES == 0)) && [[ -r /dev/tty ]]; then
        msg "Chọn đường đi của log: 0) thẳng về Wazuh"
        for i in "${!FWDS[@]}"; do msg "  $((i + 1))) qua forwarder ${FWDS[$i]}"; done
        read -r -p "Chọn [0]: " a </dev/tty
        if [[ "$a" =~ ^[0-9]+$ ]] && ((a >= 1 && a <= ${#FWDS[@]})); then FORWARDER="${FWDS[$((a - 1))]}"; fi
      fi
    fi
    [[ "$SHIP_LOGS" =~ ^(yes|no)$ ]] || fail "--ship-logs chỉ nhận yes hoặc no"
    [[ "$SHIP_LOGS" == no ]] && FORWARDER=direct
    ((YES)) || {
      read -r -p "Cài [$ROLES_ARG] lên $MY_HOST ($MY_IP)? (y/N) " a </dev/tty
      [[ "$a" =~ ^[yY] ]] || fail "Đã huỷ"
    }
    body="$(python3 -c 'import json,sys,socket
print(json.dumps({"hostname":sys.argv[1],"ip":sys.argv[2],"os":sys.argv[3],
  "fqdn":socket.getfqdn(),"roles":[r for r in sys.argv[4].split(",") if r],
  "deploy_mode":sys.argv[5],
  "log_shipping":{"enabled":sys.argv[9]=="yes","via":sys.argv[10]},
  "hardening":{"enabled":sys.argv[6]=="yes","level":int(sys.argv[7]),"ssh_key_only":sys.argv[8]=="1"}}))' \
      "$MY_HOST" "$MY_IP" "$OS_DESC" "$ROLES_ARG" "$DEPLOY_MODE" "$HARDEN" "$CIS_LEVEL" "$SSH_KEY_ONLY" \
      "$SHIP_LOGS" "$FORWARDER")"
    REG="$(http_json POST /api/v1/register "$body")" || fail "Máy chủ chung từ chối: $(detail <<<"$REG")"
    (umask 077; python3 -c 'import json,sys
d=json.loads(sys.argv[1]); d["my_ip"]=sys.argv[2]; d["my_host"]=sys.argv[3]
print(json.dumps(d, indent=2))' "$REG" "$MY_IP" "$MY_HOST" >"$SIEM_ETC/node.json")
    NODE_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["node_id"])' "$SIEM_ETC/node.json")"
    NODE_TOKEN="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["node_token"])' "$SIEM_ETC/node.json")"
    (umask 077; printf 'NODE_ID=%q\nNODE_TOKEN=%q\nBOOT_URL=%q\n' "$NODE_ID" "$NODE_TOKEN" "$BOOT_URL" >"$SIEM_ETC/node.env")
  fi
  unset INSTALL_TOKEN
fi
[[ -n "$NODE_TOKEN" ]] || fail "Máy này chưa đăng ký"

extract_bundle
# shellcheck source=lib/common.sh
source "$SIEM_HOME/bundle/lib/common.sh"
# shellcheck source=lib/runner.sh
source "$SIEM_HOME/bundle/lib/runner.sh"
# shellcheck source=versions.env
source "$SIEM_HOME/bundle/versions.env"
mkdir -p "$SIEM_STATE" "$SIEM_LOG_DIR"
export BOOT_URL NODE_ID NODE_TOKEN SIEM_CA

mapfile -t MY_ROLES < <(json_get "$SIEM_ETC/node.json" "chr(10).join(d['order'])")
say "Máy $MY_HOST ($MY_IP) cài các vai trò theo thứ tự: ${MY_ROLES[*]}"
report info "Bắt đầu cài trên $MY_HOST ($OS_DESC): ${MY_ROLES[*]}"

# Vai trò "common" (đồng bộ giờ, công cụ cơ bản) luôn chạy đầu tiên
for r in "${MY_ROLES[@]}"; do
  run_role "$r" || exit 1
done

if ((NO_WAIT)); then
  ok "Đã cài xong các vai trò trên máy này. Chạy lại script (không cần --no-wait) để chờ cả cụm và kết thúc."
  exit 0
fi
wait_cluster_complete || exit 1
finalize_node
