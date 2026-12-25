#!/usr/bin/env bash
# Shared library for the node installer scripts.
# Sourced by install.sh; not meant to be run directly.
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
# jq is not installed everywhere, so python3 is used instead (always present on Ubuntu).
# json_get FILE 'python expression over the variable d'
json_get() {
  python3 -c 'import json,sys
d=json.load(open(sys.argv[1]))
v=eval(sys.argv[2],{"d":d})
print(v if not isinstance(v,(dict,list)) else json.dumps(v))' "$1" "$2"
}
# json_str 'k1' 'v1' 'k2' 'v2' ... -> {"k1":"v1",...}; values starting with @json: are embedded as is
json_obj() {
  python3 -c 'import json,sys
a=sys.argv[1:]; o={}
for k,v in zip(a[0::2],a[1::2]):
    o[k]=json.loads(v[6:]) if v.startswith("@json:") else v
print(json.dumps(o))' "$@"
}

# ------------------------------------------------------------------- API
# Variables set by install.sh: BOOT_URL, NODE_ID, NODE_TOKEN, SIEM_CA
API_CODE=0
# api METHOD PATH [body-file] [content-type] -> prints the body on stdout, HTTP status in API_CODE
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

# Send an event to the bootstrap server; a network error never breaks the install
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
# Notice emitted by a role script during the install: shown on screen and sent to the bootstrap server
note() { say "$*"; report info "$*"; }

# ------------------------------------------------------------- KV & secret
kv_get() { api GET "/api/v1/kv/$1" | python3 -c 'import json,sys;print(json.load(sys.stdin)["value"])'; }
kv_put() { api_json PUT "/api/v1/kv/$1${3:+?create_only=1}" "$(json_obj value "$2")" >/dev/null; }
# kv_wait KEY TIMEOUT_SECONDS -> prints the value once it exists
kv_wait() {
  local key="$1" timeout="${2:-3600}" start v
  start=$(date +%s)
  while :; do
    if v="$(kv_get "$key" 2>/dev/null)"; then printf '%s\n' "$v"; return 0; fi
    (( $(date +%s) - start > timeout )) && { err "Timed out waiting for $key"; return 1; }
    sleep 5
  done
}
# secret_get NAME [length to generate if missing] > stdout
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
    (( $(date +%s) - start > ${3:-3600} )) && { err "Timed out waiting for secret $1"; return 1; }
    sleep 5
  done
}

cluster_json() { api GET /api/v1/cluster; }
# peers ROLE -> lines "ordinal name ip status", sorted by ordinal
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
# wait_peers ROLE N [STATUS_REGEX] [TIMEOUT]: wait for N nodes of a role (optionally in a matching status)
wait_peers() {
  local role="$1" n="$2" re="${3:-.}" timeout="${4:-7200}" start cnt
  start=$(date +%s)
  while :; do
    cnt="$(peers "$role" | awk -v re="$re" '$4 ~ re' | wc -l)"
    ((cnt >= n)) && return 0
    (( $(date +%s) - start > timeout )) && { err "Timed out waiting for $role ($cnt/$n)"; return 1; }
    report_state "$CUR_ROLE" waiting "$CUR_STEP" "${CUR_PROGRESS:-0}" "Waiting for $role: $cnt/$n" debug
    sleep 10
  done
}
my_ip()        { json_get "$SIEM_ETC/node.json" "d['my_ip']"; }
role_name()    { json_get "$SIEM_ETC/node.json" "d['roles']['$1']['name']"; }
role_ordinal() { json_get "$SIEM_ETC/node.json" "d['roles']['$1']['ordinal']"; }
# Brownfield: components the operator already runs. provided_roles lists the roles they replace; external
# holds how to reach them (no secrets: those are vault secrets under external/<component>/<field>).
provided_role() { [[ "$(cluster_json | python3 -c 'import json,sys;print(sys.argv[1] in json.load(sys.stdin).get("provided_roles",[]))' "$1")" == True ]]; }
role_available() { [[ "$(planned_count "$1")" != 0 ]] || provided_role "$1"; }
ext_on()  { [[ "$(cluster_json | python3 -c 'import json,sys;print(sys.argv[1] in json.load(sys.stdin).get("external",{}))' "$1")" == True ]]; }
ext_get() {
  cluster_json | python3 -c 'import json,sys
v=json.load(sys.stdin).get("external",{}).get(sys.argv[1],{}).get(sys.argv[2],"")
print(",".join(v) if isinstance(v,list) else v)' "$1" "$2"
}
# Every log goes through Kafka: the cluster's own brokers or the operator's existing Kafka
queue_planned() { [[ "$(planned_count kafka)" != 0 ]] || ext_on kafka; }
plan_opt()     { json_get "$SIEM_ETC/node.json" "d['options'].get('$1','')"; }
local_secret() { cat "$SIEM_ETC/secrets/$1"; }   # the node's own copy, works after the bootstrap is gone
has_role()     { [[ "$(json_get "$SIEM_ETC/node.json" "'$1' in d.get('roles', {})")" == True ]]; }

# Node TLS certificate issued by the internal CA (requested once, reused on re-runs)
ensure_node_cert() {
  mkdir -p "$SIEM_TLS"; chmod 700 "$SIEM_TLS"
  if [[ -s "$SIEM_TLS/node.crt" && -s "$SIEM_TLS/node.key" ]]; then return 0; fi
  local f; f="$(mktemp)"
  api_json POST "/api/v1/nodes/${NODE_ID}/cert" '{}' >"$f" || { rm -f "$f"; die "Could not obtain a certificate"; }
  (umask 077
   json_get "$f" "d['cert']" >"$SIEM_TLS/node.crt"
   json_get "$f" "d['key']" >"$SIEM_TLS/node.key"
   json_get "$f" "d['ca']" >"$SIEM_TLS/ca.crt")
  rm -f "$f"
  cat "$SIEM_TLS/node.crt" "$SIEM_TLS/ca.crt" >"$SIEM_TLS/node-chain.crt"
  chmod 644 "$SIEM_TLS/node.crt" "$SIEM_TLS/ca.crt" "$SIEM_TLS/node-chain.crt"
}

# ------------------------------------------------------------ system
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

# Enable and start a service. Without systemd (test containers) the ExecStart command runs in the background.
svc_start() {
  local name="$1"
  if has_systemd; then
    systemctl daemon-reload
    systemctl enable "$name" >/dev/null 2>&1 || true
    svc_resilience "$name"
    systemctl restart "$name"
    return
  fi
  local unit cmd user envf
  unit="$(svc_unit_file "$name")" || die "Unit $name not found"
  cmd="$(sed -n 's/^ExecStart=//p' "$unit" | head -1)"
  user="$(sed -n 's/^User=//p' "$unit" | head -1)"
  # Strip systemd special prefixes (!, -, @, +, :); "!" and "+" mean run as root, so User= is ignored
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
  warn "No systemd on this machine: running $name in the background (test use only)"
}
# Every long-running service the installer starts comes back on its own: a drop-in adds Restart=on-failure
# (unless the unit already restarts), a start-rate limit that still allows recovery, and at least 65536 open
# files. One-shot units (compose stacks, timers) are left alone. Packaged units are not edited in place.
svc_resilience() {
  local name="${1%.service}" type restart nofile dir
  type="$(systemctl show -p Type --value "$name" 2>/dev/null)"
  [[ -n "$type" && "$type" != oneshot ]] || return 0
  restart="$(systemctl show -p Restart --value "$name" 2>/dev/null)"
  nofile="$(systemctl show -p LimitNOFILE --value "$name" 2>/dev/null)"
  [[ "$restart" == no || -z "$restart" ]] && restart=on-failure
  if [[ "$nofile" != infinity ]] && ! [[ "$nofile" =~ ^[0-9]+$ && "$nofile" -ge 65536 ]]; then nofile=65536; fi
  dir="/etc/systemd/system/$name.service.d"
  mkdir -p "$dir"
  cat >"$dir/10-siem-resilience.conf" <<UNIT
# siem-installer: restart on failure, survive reboots, enough file descriptors
[Unit]
StartLimitIntervalSec=600
StartLimitBurst=10
[Service]
Restart=$restart
RestartSec=5s
LimitNOFILE=$nofile
UNIT
  chmod 644 "$dir/10-siem-resilience.conf"
  systemctl daemon-reload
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

# download URL DEST [SHA256 | URL of a sha256/sha512 file]
download() {
  local url="$1" dest="$2" sum="${3:-}" want got algo=sha256
  curl -fSL --retry 3 --connect-timeout 20 -o "$dest.part" "$url" || die "Download failed: $url"
  if [[ -n "$sum" ]]; then
    [[ "$sum" == *sha512* ]] && algo=sha512
    if [[ "$sum" == http* ]]; then
      want="$(curl -fsSL "$sum" | tr -d ' \n\t' | tr 'A-F' 'a-f')"
    else
      want="$sum"
    fi
    got="$("${algo}sum" "$dest.part" | awk '{print $1}')"
    [[ -n "$want" && "$want" == *"$got"* ]] || die "Wrong $algo checksum: $url"
  fi
  mv "$dest.part" "$dest"
}
url_exists() { curl -fsIL --max-time 20 -o /dev/null "$1"; }
# install_binary URL DEST: download an executable. A .gz URL is unpacked. If the URL does not exist, the other
# form (with or without .gz) is tried, because some projects switch between plain and gzip release files.
install_binary() {
  local url="$1" dest="$2" alt
  if [[ "$url" == *.gz ]]; then alt="${url%.gz}"; else alt="$url.gz"; fi
  if ! url_exists "$url"; then
    url_exists "$alt" || die "$url not found (nor $alt): fix the version in versions.env"
    url="$alt"
  fi
  if [[ "$url" == *.gz ]]; then
    download "$url" "$dest.gz"
    gunzip -f "$dest.gz"
  else
    download "$url" "$dest"
  fi
  chmod 755 "$dest"
}

# Newest tag of a git repository matching a pattern (e.g. 'v2.4.*'), used when no version is pinned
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
  # Container log rotation and live-restore even without the hardening role (the hardening role merges more)
  if [[ ! -s /etc/docker/daemon.json ]]; then
    install -d -m 755 /etc/docker
    printf '{\n  "log-driver": "json-file",\n  "log-opts": {"max-size": "50m", "max-file": "5"},\n  "live-restore": true\n}\n' >/etc/docker/daemon.json
  fi
  svc_start docker
}
# compose_service NAME DIR [project]: pull the images, then run the stack through a systemd unit
# (siem-compose-NAME), enabled at boot and ordered after Docker and the network; the containers also have
# restart: unless-stopped, so a crashed container comes back on its own.
compose_service() {
  local name="$1" dir="$2" proj="${3:-}" unit
  unit="/etc/systemd/system/siem-compose-$name.service"
  (cd "$dir" && docker compose ${proj:+-p "$proj"} pull -q) || warn "Could not pull every image for $name, using the local ones"
  cat >"$unit" <<UNIT
[Unit]
Description=$name (docker compose, siem-installer)
Requires=docker.service
After=docker.service network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=$dir
ExecStart=/usr/bin/docker compose ${proj:+-p $proj }up -d --remove-orphans
# upstream compose files do not always set a restart policy: make every container of the stack restart
ExecStartPost=/bin/sh -c 'ids=\$\$(/usr/bin/docker compose ${proj:+-p $proj }ps -q); [ -z "\$\$ids" ] || /usr/bin/docker update --restart unless-stopped \$\$ids >/dev/null'
ExecStop=/usr/bin/docker compose ${proj:+-p $proj }stop
TimeoutStartSec=0

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$unit"
  svc_start "siem-compose-$name"
}

compose_running() { # compose_running DIR [project] -> every container is running
  local dir="$1" proj="${2:-}" total running
  total="$(cd "$dir" && docker compose ${proj:+-p "$proj"} ps -a -q | wc -l)"
  running="$(cd "$dir" && docker compose ${proj:+-p "$proj"} ps -q --status running | wc -l)"
  ((total > 0 && running >= total))
}

# env_set FILE KEY VALUE: set KEY=VALUE in a .env file (replace if present, append otherwise)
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
# env_set_if FILE KEY VALUE: only set it if the template already has KEY (avoids adding unknown variables)
env_set_if() { grep -qE "^#?\s*${2}=" "$1" && env_set "$@" || true; }

# need_secret NAME [LEN]: print the secret, stop the install if it cannot be obtained
need_secret() {
  local v
  v="$(secret_get "$1" "${2:-0}" "${3:-}")" || die "Could not get secret $1 from the bootstrap server"
  [[ -n "$v" ]] || die "Secret $1 is empty"
  # Keep a root-only copy on the node that uses it, so the bootstrap server can be deleted without losing it
  (umask 077; mkdir -p "$SIEM_ETC/secrets/$(dirname "$1")"; printf '%s' "$v" >"$SIEM_ETC/secrets/$1")
  printf '%s' "$v"
}
env_secret()    { local v; v="$(need_secret "$3" "${4:-0}")" || exit 1; env_set "$1" "$2" "$v"; }
env_secret_if() { local v; v="$(need_secret "$3" "${4:-0}")" || exit 1; env_set_if "$1" "$2" "$v"; }

set_sysctl() { # set_sysctl KEY VALUE
  echo "$1 = $2" >"/etc/sysctl.d/90-siem-$1.conf"
  sysctl -w "$1=$2" >/dev/null 2>&1 || warn "Could not set sysctl $1 (container?)"
}

# Write a localfile snippet so the Wazuh agent on this machine reads extra logs (merged by the wazuh-agent role)
agent_dropin() { # agent_dropin NAME <<XML
  mkdir -p "$SIEM_ETC/agent.d"
  cat >"$SIEM_ETC/agent.d/$1.xml"
}

# Public facts for the final inventory (UI URLs, ports...)
publish_fact() { kv_put "inventory/$(hostname -s)/$1" "$2" || true; }

# ----------------------------------------------------------- health check
# Each role_health calls hc several times; results are collected in HC_FILE (JSON lines)
hc() { # hc "check name" command...
  local name="$1"; shift
  local out rc=0
  out="$( ( "$@" ) 2>&1 )" || rc=$?
  out="$(printf '%s' "$out" | tail -c 400)"
  python3 -c 'import json,sys;print(json.dumps({"name":sys.argv[1],"ok":sys.argv[2]=="0","detail":sys.argv[3]}))' \
    "$name" "$rc" "$out" >>"$HC_FILE"
  if ((rc == 0)); then ok "  [pass] $name"; else warn "  [fail] $name: ${out:0:200}"; fi
  return 0
}
hc_svc()  { hc "service $1 is running" svc_active "$1"; }
hc_port() { hc "port $1 is listening" port_listening "$1"; }
hc_http() { # hc_http NAME URL [curl args]
  local name="$1" url="$2"; shift 2
  hc "$name" curl -fsS -o /dev/null --max-time 15 "$@" "$url"
}

# ------------------------------------------------------------ integrations
# integration NAME SOURCE TARGET STATUS DETAIL   (STATUS: verified|failed|pending|manual)
integration() {
  local j
  j="$(json_obj name "$1" source "$2" target "$3" status "$4" detail "${5:-}")"
  api_json POST /api/v1/integrations "$j" >/dev/null 2>&1 || true
}
# hc_int NAME SOURCE TARGET command...: a health check that also reports the state of an integration flow
hc_int() {
  local name="$1" src="$2" dst="$3" out rc=0; shift 3
  out="$( ( "$@" ) 2>&1 )" || rc=$?
  if ((rc == 0)); then
    integration "$name" "$src" "$dst" verified "$(tail -c 300 <<<"$out")"
  else
    integration "$name" "$src" "$dst" failed "$(tail -c 300 <<<"$out")"
  fi
  hc "integration: $name" test "$rc" = 0
}
# Random marker used to tag end-to-end test events
e2e_nonce() { echo "SIEME2E$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"; }
# The cluster runs Wazuh 5 (plan option wazuh_major)
cluster_wazuh5() { [[ "$(json_get "$SIEM_ETC/node.json" "str(d['options'].get('wazuh_major') or '4.14')")" == 5* ]]; }
# e2e_msg NONCE SOURCE: the syslog message (after "<date> <host> ") of an end-to-end test event. Wazuh 4: matched by
# the installer's rule 100900. Wazuh 5 keeps only what its decoders understand searchable (the raw line is stored but
# not indexed), so the event is an SSH login failure whose user name is the nonce: decoded by the standard
# system-auth integration, found by user.name. 192.0.2.10 is a documentation address (RFC 5737).
e2e_msg() {
  if cluster_wazuh5; then
    printf 'sshd[4242]: Invalid user siem-e2e-%s from 192.0.2.10 port 4242' "$1"
  else
    printf 'siem-e2e: SIEM-E2E-TEST nonce=%s source=%s' "$1" "$2"
  fi
}
