#!/usr/bin/env bash
# Thư viện dùng chung cho script cài đặt trên node.
# Được install.sh nạp (source); không chạy trực tiếp.
# shellcheck disable=SC2034

SIEM_PREFIX="${SIEM_PREFIX:-}"
SIEM_ETC="${SIEM_PREFIX}/etc/siem-installer"
SIEM_STATE="${SIEM_PREFIX}/var/lib/siem-installer"
SIEM_LOG_DIR="${SIEM_PREFIX}/var/log/siem-installer"
SIEM_HOME="${SIEM_PREFIX}/opt/siem-installer"
SIEM_TLS="${SIEM_ETC}/tls"

if [[ -t 1 ]]; then
  C_R=$'\e[31m'; C_G=$'\e[32m'; C_Y=$'\e[33m'; C_B=$'\e[34m'; C_D=$'\e[2m'; C_0=$'\e[0m'
else
  C_R=; C_G=; C_Y=; C_B=; C_D=; C_0=
fi

ts() { date -u +%H:%M:%S; }
say()  { printf '%s %s%s%s\n' "$(ts)" "$C_B" "$*" "$C_0" >&2; }
ok()   { printf '%s %s✔ %s%s\n' "$(ts)" "$C_G" "$*" "$C_0" >&2; }
warn() { printf '%s %s! %s%s\n' "$(ts)" "$C_Y" "$*" "$C_0" >&2; }
err()  { printf '%s %s✘ %s%s\n' "$(ts)" "$C_R" "$*" "$C_0" >&2; }
die()  { err "$*"; exit 1; }

# ------------------------------------------------------------------ JSON
# jq không có sẵn trên mọi máy, nên dùng python3 (Ubuntu luôn có).
# json_get FILE 'biểu thức python trên biến d'
json_get() {
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
v=eval(sys.argv[2],{"d":d})
print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1" "$2"
}
# json_str 'k1' 'v1' 'k2' 'v2' ... -> {"k1":"v1",...}; giá trị bắt đầu bằng @json: được nhúng nguyên
json_obj() {
  python3 -c 'import json,sys
a=sys.argv[1:]; o={}
for k,v in zip(a[0::2],a[1::2]):
    o[k]=json.loads(v[6:]) if v.startswith("@json:") else v
print(json.dumps(o))' "$@"
}

# ------------------------------------------------------------------- API
# Các biến do install.sh đặt: BOOT_URL, NODE_ID, NODE_TOKEN, SIEM_CA
API_CODE=0
# api METHOD PATH [file-body] [content-type] -> in body ra stdout, mã HTTP vào API_CODE
api() {
  local method="$1" path="$2" body="${3:-}" ctype="${4:-application/json}" out code tries=0
  out="$(mktemp)"
  while :; do
    tries=$((tries + 1))
    local args=(-sS -o "$out" -w '%{http_code}' --connect-timeout 10 --max-time 300
      --cacert "$SIEM_CA" -X "$method"
      -H "Authorization: Bearer ${NODE_TOKEN:-}" -H "X-Node-Id: ${NODE_ID:-}")
    if [[ -n "$body" ]]; then
      args+=(-H "Content-Type: $ctype" --data-binary "@$body")
    fi
    code="$(curl "${args[@]}" "${BOOT_URL}${path}" 2>/dev/null)" || code=000
    if [[ "$code" == 000 || "$code" == 5* ]] && ((tries < 5)); then
      sleep $((tries * 3)); continue
    fi
    break
  done
  API_CODE="$code"
  cat "$out"; rm -f "$out"
  [[ "$code" == 2* ]]
}

api_json() { # api_json METHOD PATH JSON
  local f rc=0
  f="$(mktemp)"; printf '%s' "$3" >"$f"
  api "$1" "$2" "$f" || rc=$?
  rm -f "$f"; return "$rc"
}

# Gửi sự kiện lên máy chủ chung; lỗi mạng không làm hỏng việc cài
report() { # report LEVEL MESSAGE [ROLE] [STEP]
  [[ -n "${NODE_ID:-}" ]] || return 0
  local j
  j="$(json_obj level "$1" message "$2" role "${3:-${CUR_ROLE:-}}" step "${4:-${CUR_STEP:-}}")"
  api_json POST "/api/v1/nodes/${NODE_ID}/events" "$j" >/dev/null 2>&1 || true
}
report_state() { # report_state ROLE STATUS STEP PROGRESS [MESSAGE] [LEVEL]
  local j
  j="$(json_obj role "$1" status "$2" step "$3" progress "@json:$4" message "${5:-}" level "${6:-info}")"
  api_json POST "/api/v1/nodes/${NODE_ID}/events" "$j" >/dev/null 2>&1 || true
}
# Thông báo do script vai trò phát ra trong lúc cài: hiện trên màn hình và gửi về máy chủ chung
note() { say "$*"; report info "$*"; }

# ------------------------------------------------------------- KV & secret
kv_get() { api GET "/api/v1/kv/$1" | python3 -c 'import json,sys;print(json.load(sys.stdin)["value"])'; }
kv_put() { api_json PUT "/api/v1/kv/$1${3:+?create_only=1}" "$(json_obj value "$2")" >/dev/null; }
# kv_wait KEY TIMEOUT_SECONDS -> in giá trị khi có
kv_wait() {
  local key="$1" timeout="${2:-3600}" start v
  start=$(date +%s)
  while :; do
    if v="$(kv_get "$key" 2>/dev/null)"; then printf '%s\n' "$v"; return 0; fi
    (( $(date +%s) - start > timeout )) && { err "Hết thời gian chờ $key"; return 1; }
    sleep 5
  done
}
# secret_get NAME [độ dài để tự sinh nếu chưa có] > stdout
secret_get() { # secret_get NAME [LEN] [alnum]
  local gen="${2:-0}" an=0
  [[ "${3:-}" == alnum ]] && an=1
  api GET "/api/v1/secrets/$1?generate=${gen}&alnum=${an}"
}
secret_put() { # secret_put NAME FILE [create_only]
  api PUT "/api/v1/secrets/$1${3:+?create_only=1}" "$2" application/octet-stream >/dev/null
}
secret_wait() { # secret_wait NAME OUTFILE TIMEOUT
  local start; start=$(date +%s)
  while :; do
    if secret_get "$1" >"$2" 2>/dev/null; then return 0; fi
    (( $(date +%s) - start > ${3:-3600} )) && { err "Hết thời gian chờ secret $1"; return 1; }
    sleep 5
  done
}

cluster_json() { api GET /api/v1/cluster; }
# peers ROLE -> dòng "ordinal name ip status", sắp theo ordinal
peers() {
  cluster_json | python3 -c 'import json,sys
d=json.load(sys.stdin); out=[]
for n in d["nodes"]:
    r=n["roles"].get(sys.argv[1])
    if r: out.append((r["ordinal"], r["name"], n["ip"], r["status"]))
for o in sorted(out): print(*o)' "$1"
}
planned_count() {
  cluster_json | python3 -c 'import json,sys;print(json.load(sys.stdin)["plan_roles"].get(sys.argv[1],0))' "$1"
}
# wait_peers ROLE N [STATUS_REGEX] [TIMEOUT]: chờ đủ N node của vai trò (tuỳ chọn: ở trạng thái khớp)
wait_peers() {
  local role="$1" n="$2" re="${3:-.}" timeout="${4:-7200}" start cnt
  start=$(date +%s)
  while :; do
    cnt="$(peers "$role" | awk -v re="$re" '$4 ~ re' | wc -l)"
    ((cnt >= n)) && return 0
    (( $(date +%s) - start > timeout )) && { err "Hết thời gian chờ $role ($cnt/$n)"; return 1; }
    report_state "$CUR_ROLE" waiting "$CUR_STEP" "${CUR_PROGRESS:-0}" "Đang chờ $role: $cnt/$n" debug
    sleep 10
  done
}
my_ip()        { json_get "$SIEM_ETC/node.json" "d['my_ip']"; }
role_name()    { json_get "$SIEM_ETC/node.json" "d['roles']['$1']['name']"; }
role_ordinal() { json_get "$SIEM_ETC/node.json" "d['roles']['$1']['ordinal']"; }
plan_opt()     { json_get "$SIEM_ETC/node.json" "d['options'].get('$1','')"; }

# Chứng chỉ TLS của node do CA nội bộ cấp (chỉ xin một lần, chạy lại thì dùng lại)
ensure_node_cert() {
  mkdir -p "$SIEM_TLS"; chmod 700 "$SIEM_TLS"
  if [[ -s "$SIEM_TLS/node.crt" && -s "$SIEM_TLS/node.key" ]]; then return 0; fi
  local f; f="$(mktemp)"
  api_json POST "/api/v1/nodes/${NODE_ID}/cert" '{}' >"$f" || { rm -f "$f"; die "Không xin được chứng chỉ"; }
  (umask 077
   json_get "$f" "d['cert']" >"$SIEM_TLS/node.crt"
   json_get "$f" "d['key']" >"$SIEM_TLS/node.key"
   json_get "$f" "d['ca']" >"$SIEM_TLS/ca.crt")
  rm -f "$f"
  cat "$SIEM_TLS/node.crt" "$SIEM_TLS/ca.crt" >"$SIEM_TLS/node-chain.crt"
  chmod 644 "$SIEM_TLS/node.crt" "$SIEM_TLS/ca.crt" "$SIEM_TLS/node-chain.crt"
}

# ------------------------------------------------------------ hệ thống
export DEBIAN_FRONTEND=noninteractive
apt_wait_lock() {
  local i
  for i in $(seq 1 60); do
    fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || return 0
    sleep 5
  done
}
apt_update() { apt_wait_lock; apt-get update -qq; }
apt_install() {
  apt_wait_lock
  apt-get install -y -qq -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
}
pkg_installed() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"; }

has_systemd() { [[ -d /run/systemd/system ]]; }

# Bật và khởi động dịch vụ. Máy không có systemd (container thử nghiệm) thì chạy ExecStart nền.
svc_start() {
  local name="$1"
  if has_systemd; then
    systemctl daemon-reload
    systemctl enable "$name" >/dev/null 2>&1 || true
    systemctl restart "$name"
    return
  fi
  local unit cmd user envf
  unit="$(svc_unit_file "$name")" || die "Không thấy unit $name"
  cmd="$(sed -n 's/^ExecStart=//p' "$unit" | head -1)"
  user="$(sed -n 's/^User=//p' "$unit" | head -1)"
  # Bỏ tiền tố đặc biệt của systemd (!, -, @, +, :); "!" và "+" nghĩa là chạy bằng root, bỏ qua User=
  case "${cmd:0:1}" in '!'|'+') user="" ;; esac
  while [[ "$cmd" == [-@!+:]* ]]; do cmd="${cmd:1}"; done
  envf="$(sed -n 's/^EnvironmentFile=-\{0,1\}//p' "$unit" | head -1)"
  svc_stop "$name" || true
  mkdir -p /run/siem-svc
  local wrap="set -a; [ -f '$envf' ] && . '$envf'; set +a; exec $cmd"
  if [[ -n "$user" && "$user" != root ]]; then
    nohup setsid su -s /bin/bash "$user" -c "$wrap" >>"$SIEM_LOG_DIR/svc-$name.log" 2>&1 &
  else
    nohup setsid bash -c "$wrap" >>"$SIEM_LOG_DIR/svc-$name.log" 2>&1 &
  fi
  echo $! >"/run/siem-svc/$name.pid"
  warn "Máy không có systemd: chạy $name ở chế độ nền (chỉ dùng cho thử nghiệm)"
}
svc_stop() {
  local name="$1"
  if has_systemd; then systemctl stop "$name"; return; fi
  if [[ -f "/run/siem-svc/$name.pid" ]]; then
    kill -- "-$(cat "/run/siem-svc/$name.pid")" 2>/dev/null || kill "$(cat "/run/siem-svc/$name.pid")" 2>/dev/null || true
    rm -f "/run/siem-svc/$name.pid"; sleep 2
  fi
}
svc_active() {
  local name="$1"
  if has_systemd; then systemctl is-active --quiet "$name"; return; fi
  [[ -f "/run/siem-svc/$name.pid" ]] && kill -0 "$(cat "/run/siem-svc/$name.pid")" 2>/dev/null
}
svc_unit_file() {
  local f
  for f in "/etc/systemd/system/$1.service" "/lib/systemd/system/$1.service" "/usr/lib/systemd/system/$1.service"; do
    [[ -f "$f" ]] && { echo "$f"; return 0; }
  done
  return 1
}

port_listening() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q .; }
wait_port() { # wait_port PORT TIMEOUT
  local i
  for ((i = 0; i < ${2:-120}; i += 2)); do port_listening "$1" && return 0; sleep 2; done
  return 1
}
wait_http() { # wait_http URL TIMEOUT [curl args...]
  local url="$1" t="${2:-300}" i; shift 2 || true
  for ((i = 0; i < t; i += 5)); do
    curl -fsS -o /dev/null --max-time 10 "$@" "$url" 2>/dev/null && return 0
    sleep 5
  done
  return 1
}

# download URL DEST [SHA256 | URL tới file sha256/sha512]
download() {
  local url="$1" dest="$2" sum="${3:-}" want got algo=sha256
  curl -fSL --retry 3 --connect-timeout 20 -o "$dest.part" "$url" || die "Tải thất bại: $url"
  if [[ -n "$sum" ]]; then
    [[ "$sum" == *sha512* ]] && algo=sha512
    if [[ "$sum" == http* ]]; then
      want="$(curl -fsSL "$sum" | tr -d ' \n\t' | tr 'A-F' 'a-f')"
    else
      want="$sum"
    fi
    got="$("${algo}sum" "$dest.part" | awk '{print $1}')"
    [[ -n "$want" && "$want" == *"$got"* ]] || die "Sai mã kiểm tra $algo: $url"
  fi
  mv "$dest.part" "$dest"
}
url_exists() { curl -fsIL --max-time 20 -o /dev/null "$1"; }

# Tag mới nhất của repo git khớp mẫu (vd 'v2.4.*'), dùng khi chưa ghim phiên bản
git_latest_tag() {
  git ls-remote --tags --refs "$1" "$2" | awk -F/ '{print $NF}' | sort -V | tail -1
}
git_checkout() { # git_checkout REPO DIR TAG
  if [[ -d "$2/.git" ]]; then
    git -C "$2" fetch -q --tags origin
  else
    git clone -q "$1" "$2"
  fi
  git -C "$2" -c advice.detachedHead=false checkout -q "$3"
}

install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then return 0; fi
  apt_install ca-certificates curl gnupg
  install -m 0755 -d /etc/apt/keyrings
  local id codename
  id="$(. /etc/os-release && echo "$ID")"; codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"
  curl -fsSL "https://download.docker.com/linux/${id}/gpg" -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/${id} ${codename} stable" \
    >/etc/apt/sources.list.d/docker.list
  apt_update
  apt_install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  svc_start docker
}
compose_running() { # compose_running DIR [project] -> mọi container đang chạy
  local dir="$1" proj="${2:-}" total running
  total="$(cd "$dir" && docker compose ${proj:+-p "$proj"} ps -a -q | wc -l)"
  running="$(cd "$dir" && docker compose ${proj:+-p "$proj"} ps -q --status running | wc -l)"
  ((total > 0 && running >= total))
}

# env_set FILE KEY VALUE: đặt KEY=VALUE trong file .env (thay nếu có, thêm nếu chưa)
env_set() {
  local f="$1" k="$2" v="$3"
  touch "$f"
  if grep -qE "^#?\s*${k}=" "$f"; then
    python3 - "$f" "$k" "$v" <<'PY'
import re, sys
f, k, v = sys.argv[1:]
s = open(f).read()
s = re.sub(r"^#?\s*" + re.escape(k) + r"=.*$", lambda m: f"{k}={v}", s, count=1, flags=re.M)
open(f, "w").write(s)
PY
  else
    printf '%s=%s\n' "$k" "$v" >>"$f"
  fi
}
# env_set_if FILE KEY VALUE: chỉ đặt nếu file mẫu đã có KEY (tránh thêm biến lạ)
env_set_if() { grep -qE "^#?\s*${2}=" "$1" && env_set "$@" || true; }

# need_secret NAME [LEN]: in secret, dừng hẳn nếu không lấy được
need_secret() {
  local v
  v="$(secret_get "$1" "${2:-0}" "${3:-}")" || die "Không lấy được secret $1 từ máy chủ chung"
  [[ -n "$v" ]] || die "Secret $1 rỗng"
  # Giữ một bản trên chính node cần nó (chỉ root đọc), để máy chủ chung có thể xoá mà không mất mật khẩu
  (umask 077; mkdir -p "$SIEM_ETC/secrets/$(dirname "$1")"; printf '%s' "$v" >"$SIEM_ETC/secrets/$1")
  printf '%s' "$v"
}
env_secret()    { local v; v="$(need_secret "$3" "${4:-0}")" || exit 1; env_set "$1" "$2" "$v"; }
env_secret_if() { local v; v="$(need_secret "$3" "${4:-0}")" || exit 1; env_set_if "$1" "$2" "$v"; }

set_sysctl() { # set_sysctl KEY VALUE
  echo "$1 = $2" >"/etc/sysctl.d/90-siem-$1.conf"
  sysctl -w "$1=$2" >/dev/null 2>&1 || warn "Không đặt được sysctl $1 (container?)"
}

# Ghi một đoạn cấu hình localfile để Wazuh agent trên máy này đọc thêm log (vai trò wazuh-agent gộp lại)
agent_dropin() { # agent_dropin NAME <<XML
  mkdir -p "$SIEM_ETC/agent.d"
  cat >"$SIEM_ETC/agent.d/$1.xml"
}

# Thông tin công khai đưa vào inventory cuối cùng (URL giao diện, cổng...)
publish_fact() { kv_put "inventory/$(hostname -s)/$1" "$2" || true; }

# ----------------------------------------------------------- health check
# Mỗi role_health gọi hc nhiều lần; kết quả gom vào HC_FILE (JSON lines)
hc() { # hc "tên kiểm tra" lệnh...
  local name="$1"; shift
  local out rc=0
  out="$( ( "$@" ) 2>&1 )" || rc=$?
  out="$(printf '%s' "$out" | tail -c 400)"
  python3 -c 'import json,sys;print(json.dumps({"name":sys.argv[1],"ok":sys.argv[2]=="0","detail":sys.argv[3]}))' \
    "$name" "$rc" "$out" >>"$HC_FILE"
  if ((rc == 0)); then ok "  [đạt] $name"; else warn "  [chưa đạt] $name: ${out:0:200}"; fi
  return 0
}
hc_svc()  { hc "dịch vụ $1 đang chạy" svc_active "$1"; }
hc_port() { hc "cổng $1 đang lắng nghe" port_listening "$1"; }
hc_http() { # hc_http NAME URL [curl args]
  local name="$1" url="$2"; shift 2
  hc "$name" curl -fsS -o /dev/null --max-time 15 "$@" "$url"
}

# ------------------------------------------------------------ tích hợp
# integration NAME SOURCE TARGET STATUS DETAIL   (STATUS: verified|failed|pending|manual)
integration() {
  local j
  j="$(json_obj name "$1" source "$2" target "$3" status "$4" detail "${5:-}")"
  api_json POST /api/v1/integrations "$j" >/dev/null 2>&1 || true
}
# hc_int NAME SOURCE TARGET lệnh...: vừa là kiểm tra sức khoẻ, vừa báo trạng thái luồng tích hợp
hc_int() {
  local name="$1" src="$2" dst="$3" out rc=0; shift 3
  out="$( ( "$@" ) 2>&1 )" || rc=$?
  if ((rc == 0)); then
    integration "$name" "$src" "$dst" verified "$(tail -c 300 <<<"$out")"
  else
    integration "$name" "$src" "$dst" failed "$(tail -c 300 <<<"$out")"
  fi
  hc "tích hợp: $name" test "$rc" = 0
}
# Mã ngẫu nhiên dùng để đánh dấu sự kiện thử đầu-cuối
e2e_nonce() { echo "SIEME2E$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"; }
