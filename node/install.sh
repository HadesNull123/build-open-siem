#!/usr/bin/env bash
# SIEM node installer. The bootstrap server serves this file at /install.sh
# or exports it as a per-tool script from the web UI.
#
# Usage:
#   sudo bash install.sh                       asks for the install password, then lets you pick roles
#   sudo bash install.sh --role kafka --yes    no questions (password from SIEM_INSTALL_TOKEN or
#                                              SIEM_INSTALL_TOKEN_FILE)
# Options:
#   --role a,b       roles to install on this machine (see the list with --list)
#   --list           print the roles and how many machines the plan still needs
#   --ip IP          IP the other nodes use to reach this machine (auto-detected by default)
#   --hostname NAME  machine name (default: hostname -s)
#   --yes            do not ask for confirmation
#   --force          re-run steps that are already done
#   --renew-cert     new node certificate from the cluster CA (they last 825 days), then every step again so each
#                    service picks it up (implies --refresh and --force)
#   --refresh        on a machine that is already installed: register again with the install password, re-run
#                    the steps that depend on the other machines (new machines and modules added later), then
#                    the health checks; keeps the roles and options chosen at install
#   --no-wait        exit once the roles are installed, without waiting for the whole cluster
#   --verbose        show the full output of every step
#   --skip-os-check  allow an untested operating system
#   --harden / --no-harden   CIS hardening of the OS before installing (default: on; asked [Y/n] when interactive)
#   --cis-level 1|2  CIS level (default 1)
#   --firewall / --no-firewall   nftables allow-list built from the cluster (default: off; asked [y/N] when interactive)
#   --admin-cidr CIDR    network allowed to reach the admin web UIs and SSH when --firewall is on (e.g. 10.10.0.0/24)
#   --ssh-key-only   disable SSH password login (only if the machine already has an SSH key, to avoid lock-out)
#   --deploy-mode auto|native|docker   install with OS packages or Docker (auto: per role)
#   --ship-logs yes|no   send this machine's logs to the SIEM (default yes; no = keep logs local only)
#   --forwarder auto|NAME|direct   auto (default) = through a forwarder and Kafka when the cluster has forwarders;
#                                  NAME = a given forwarder (e.g. vector-1); direct = straight to Wazuh, no queue
#   --versions pinned|latest  pinned = tested versions from versions.env (default);
#                    latest = newest stable release of each component at install time (UNTESTED)
#   --sources a,b    optional log sources for cloud-logs / log-pipeline (e.g. gcp-pubsub,office365,syslog-plain)
set -Eeuo pipefail
umask 022

BOOT_URL="__BOOT_URL__"
BOOT_PIN="__BOOT_PIN__"
CA_SHA256="__CA_SHA256__"
# When a per-tool script is exported, the bootstrap server fills in the allowed roles and the options
EXPORT_ROLES="__EXPORT_ROLES__"
EXPORT_MODE="__EXPORT_MODE__"
EXPORT_HARDEN="__EXPORT_HARDEN__"
EXPORT_FIREWALL="__EXPORT_FIREWALL__"
EXPORT_ADMIN_CIDR="__EXPORT_ADMIN_CIDR__"
EXPORT_CIS_LEVEL="__EXPORT_CIS_LEVEL__"
EXPORT_DEPLOY_MODE="__EXPORT_DEPLOY_MODE__"
EXPORT_SHIP_LOGS="__EXPORT_SHIP_LOGS__"
EXPORT_FORWARDER="__EXPORT_FORWARDER__"
EXPORT_VERSIONS="__EXPORT_VERSIONS__"
EXPORT_SOURCES="__EXPORT_SOURCES__"
[[ "$EXPORT_SOURCES" == "__EXPORT_""SOURCES__" ]] && EXPORT_SOURCES=""
[[ "$EXPORT_VERSIONS" == "__EXPORT_""VERSIONS__" ]] && EXPORT_VERSIONS=pinned
[[ "$EXPORT_SHIP_LOGS" == "__EXPORT_""SHIP_LOGS__" ]] && EXPORT_SHIP_LOGS=ask
[[ "$EXPORT_FORWARDER" == "__EXPORT_""FORWARDER__" ]] && EXPORT_FORWARDER=ask
[[ "$EXPORT_HARDEN" == "__EXPORT_""HARDEN__" ]] && EXPORT_HARDEN=ask
[[ "$EXPORT_FIREWALL" == "__EXPORT_""FIREWALL__" ]] && EXPORT_FIREWALL=ask
[[ "$EXPORT_ADMIN_CIDR" == "__EXPORT_""ADMIN_CIDR__" ]] && EXPORT_ADMIN_CIDR=""
[[ "$EXPORT_CIS_LEVEL" == "__EXPORT_""CIS_LEVEL__" ]] && EXPORT_CIS_LEVEL=1
[[ "$EXPORT_DEPLOY_MODE" == "__EXPORT_""DEPLOY_MODE__" ]] && EXPORT_DEPLOY_MODE=auto

ROLES_ARG="" YES=0 LIST=0 NO_WAIT=0 SKIP_OS=0 MY_IP="" MY_HOST=""
SIEM_FORCE=0 SIEM_VERBOSE=0 SIEM_REFRESH=0 RENEW_CERT=0
FIREWALL="$EXPORT_FIREWALL" ADMIN_CIDR="$EXPORT_ADMIN_CIDR"
HARDEN="$EXPORT_HARDEN" CIS_LEVEL="$EXPORT_CIS_LEVEL" SSH_KEY_ONLY=0 DEPLOY_MODE="$EXPORT_DEPLOY_MODE"
SHIP_LOGS="$EXPORT_SHIP_LOGS" FORWARDER="$EXPORT_FORWARDER" VERSIONS="$EXPORT_VERSIONS" SOURCES="$EXPORT_SOURCES"
while (($#)); do
  case "$1" in
    --role|--roles) ROLES_ARG="$2"; shift ;;
    --list) LIST=1 ;;
    --ip) MY_IP="$2"; shift ;;
    --hostname) MY_HOST="$2"; shift ;;
    --yes|-y) YES=1 ;;
    --force) SIEM_FORCE=1 ;;
    --refresh) SIEM_REFRESH=1 ;;
    --renew-cert) SIEM_REFRESH=1; SIEM_FORCE=1; RENEW_CERT=1 ;;
    --no-wait) NO_WAIT=1 ;;
    --verbose|-v) SIEM_VERBOSE=1 ;;
    --skip-os-check) SKIP_OS=1 ;;
    --harden) HARDEN=yes ;;
    --no-harden) HARDEN=no ;;
    --firewall) FIREWALL=yes ;;
    --no-firewall) FIREWALL=no ;;
    --admin-cidr) ADMIN_CIDR="$2"; shift ;;
    --cis-level) CIS_LEVEL="$2"; shift ;;
    --ssh-key-only) SSH_KEY_ONLY=1 ;;
    --deploy-mode) DEPLOY_MODE="$2"; shift ;;
    --ship-logs) SHIP_LOGS="$2"; shift ;;
    --forwarder) FORWARDER="$2"; shift ;;
    --versions) VERSIONS="$2"; shift ;;
    --sources) SOURCES="$2"; shift ;;
    -h|--help) sed -n '2,32p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done
export SIEM_FORCE SIEM_VERBOSE SIEM_REFRESH

SIEM_PREFIX="${SIEM_PREFIX:-}"
SIEM_ETC="${SIEM_PREFIX}/etc/siem-installer"
SIEM_HOME="${SIEM_PREFIX}/opt/siem-installer"
SIEM_CA="$SIEM_ETC/bootstrap-ca.crt"

msg() { printf '%s\n' "$*" >&2; }
fail() { printf '\e[31m✘ %s\e[0m\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- machine checks
if [[ "$(id -u)" != 0 ]]; then
  fail "Run this script as root: sudo bash $0 (root is needed to install packages, create service users and harden)"
fi
[[ "$CIS_LEVEL" =~ ^[12]$ ]] || fail "--cis-level accepts 1 or 2"
[[ "$DEPLOY_MODE" =~ ^(auto|native|docker)$ ]] || fail "--deploy-mode accepts auto, native or docker"
[[ "$VERSIONS" =~ ^(pinned|latest)$ ]] || fail "--versions accepts pinned or latest"
if [[ -r /etc/os-release ]]; then
  # shellcheck source=/dev/null
  . /etc/os-release
fi
OS_DESC="${PRETTY_NAME:-unknown}"
# Supported: Ubuntu 22.04/24.04 LTS and Debian 12, on any x86_64 machine (bare metal, any hypervisor, any cloud VM).
# Nothing depends on a cloud provider: no metadata service, no managed load balancer or VIP, no cloud storage.
supported_os() {
  case "${ID:-}:${VERSION_ID:-}" in ubuntu:22.04|ubuntu:24.04|debian:12) return 0 ;; esac
  return 1
}
if ! supported_os && ((SKIP_OS == 0)); then
  fail "Supported systems: Ubuntu 22.04/24.04 and Debian 12 (this machine: $OS_DESC). Use --skip-os-check to try anyway."
fi
[[ "$(uname -m)" == x86_64 ]] || ((SKIP_OS)) || fail "Only x86_64 is supported (this machine: $(uname -m)). Use --skip-os-check to try anyway."
need=()
for c in curl python3 tar sha256sum ss; do command -v "$c" >/dev/null 2>&1 || need+=("$c"); done
if ((${#need[@]})); then
  msg "Installing missing tools: ${need[*]}"
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq curl python3 tar coreutils iproute2 >/dev/null
fi

mkdir -p "$SIEM_ETC" "$SIEM_HOME"
chmod 700 "$SIEM_ETC"

# ------------------------------------------- trust the bootstrap server (pinned key)
if [[ ! -s "$SIEM_CA" ]] || ! echo "$CA_SHA256  $SIEM_CA" | sha256sum -c --quiet - 2>/dev/null; then
  curl -fsS -k --pinnedpubkey "sha256//$BOOT_PIN" "$BOOT_URL/ca.crt" -o "$SIEM_CA.tmp" \
    || fail "Cannot reach the bootstrap server $BOOT_URL or its TLS key does not match (possible impersonation)"
  echo "$CA_SHA256  $SIEM_CA.tmp" | sha256sum -c --quiet - || fail "The downloaded CA does not match its checksum"
  mv "$SIEM_CA.tmp" "$SIEM_CA"
fi

# ------------------------------------------------------------- load the library
extract_bundle() {
  local dest="$SIEM_HOME/bundle"
  rm -rf "$dest.new"; mkdir -p "$dest.new"
  if [[ "$EXPORT_MODE" != "__EXPORT_""MODE__" ]] && grep -q '^__SIEM_BUNDLE_BELOW__$' "$0" 2>/dev/null; then
    sed '1,/^__SIEM_BUNDLE_BELOW__$/d' "$0" | base64 -d | tar xz -C "$dest.new"
  else
    local hdr; hdr="$(mktemp)"
    curl -fsS --cacert "$SIEM_CA" -D "$hdr" -H "Authorization: Bearer $NODE_TOKEN" -H "X-Node-Id: $NODE_ID" \
      "$BOOT_URL/api/v1/bundle.tar.gz" -o "$SIEM_HOME/bundle.tgz" || fail "Could not download the script bundle"
    local want; want="$(tr -d '\r' <"$hdr" | awk -F': ' 'tolower($1)=="x-bundle-sha256"{print $2}')"
    rm -f "$hdr"
    echo "$want  $SIEM_HOME/bundle.tgz" | sha256sum -c --quiet - || fail "The downloaded script bundle is corrupted"
    tar xzf "$SIEM_HOME/bundle.tgz" -C "$dest.new"
  fi
  rm -rf "$dest"; mv "$dest.new" "$dest"
}

http_json() { # http_json METHOD PATH [JSON] (uses the install password)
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

# ----------------------------------------------- register or reuse the token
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

if [[ "$SIEM_REFRESH" == 1 ]]; then
  # Same roles and options as at install, taken from the machine's own record
  [[ -f "$SIEM_ETC/node.json" ]] || fail "--refresh is for a machine that is already installed ($SIEM_ETC/node.json is missing)"
  eval "$(python3 - "$SIEM_ETC/node.json" <<'PY'
import json, shlex, sys
d = json.load(open(sys.argv[1]))
auto = {"common", "hardening", "hardening-post", "firewall", "log-shipper", "velociraptor-client", "wazuh-agent"}
roles = [r for r in d.get("order", []) if r not in auto] or [r for r in d.get("order", []) if r == "wazuh-agent"]
h = d.get("hardening") or {}; fw = d.get("firewall") or {}; ls = d.get("log_shipping") or {}
out = {"ROLES_ARG": ",".join(roles), "HARDEN": "yes" if h.get("enabled") else "no", "CIS_LEVEL": str(h.get("level", 1)),
       "FIREWALL": "yes" if fw.get("enabled") else "no", "ADMIN_CIDR": fw.get("admin_cidr", ""),
       "DEPLOY_MODE": d.get("deploy_mode", "auto"), "VERSIONS": d.get("versions", "pinned"),
       "SHIP_LOGS": "yes" if ls.get("enabled", True) else "no", "FORWARDER": ls.get("via", "auto") or "auto",
       "MY_IP": d.get("my_ip", ""), "MY_HOST": d.get("my_host", "") or ""}
if out["FORWARDER"] == "none":
    out["FORWARDER"] = "auto"
for k, v in out.items():
    print(f"{k}={shlex.quote(str(v))}")
PY
)"
  [[ -n "$ROLES_ARG" ]] || fail "No role recorded in $SIEM_ETC/node.json"
  if [[ "$RENEW_CERT" == 1 && -s "$SIEM_ETC/tls/node.crt" ]]; then
    bk="$SIEM_ETC/tls/old-$(date +%Y%m%d%H%M%S)"
    mkdir -p "$bk"; chmod 700 "$bk"
    mv "$SIEM_ETC/tls/node.crt" "$SIEM_ETC/tls/node.key" "$bk/" 2>/dev/null || true
    msg "Old node certificate moved to $bk; a new one is issued now"
  fi
  YES=1; NODE_TOKEN=""
  msg "Refresh of $MY_HOST: roles $ROLES_ARG"
fi

if [[ -z "$NODE_TOKEN" || -n "$ROLES_ARG" || "$LIST" == 1 ]]; then
  INSTALL_TOKEN="${SIEM_INSTALL_TOKEN:-}"
  if [[ -z "$INSTALL_TOKEN" && -n "${SIEM_INSTALL_TOKEN_FILE:-}" ]]; then
    INSTALL_TOKEN="$(tr -d ' \n\r' <"$SIEM_INSTALL_TOKEN_FILE")"
  fi
  if [[ -z "$INSTALL_TOKEN" ]]; then
    [[ -r /dev/tty ]] || fail "The install password is required: set SIEM_INSTALL_TOKEN_FILE or run in a terminal"
    read -r -s -p "Install password (from the bootstrap server administrator): " INSTALL_TOKEN </dev/tty
    echo >&2
  fi
  PLAN="$(http_json GET /api/v1/plan)" || fail "Wrong install password or refused by the bootstrap server: $(detail <<<"$PLAN")"

  allowed="$EXPORT_ROLES"
  [[ "$allowed" == "__EXPORT_""ROLES__" ]] && allowed=""
  # Role list shown as: [number] id | registered/planned | description
  mapfile -t MENU < <(python3 -c 'import json,sys
d=json.loads(sys.argv[1]); allow=[x for x in sys.argv[2].split(",") if x]
for r in d["roles"]:
    if allow and r["id"] not in allow: continue
    if r["id"]=="wazuh-agent" or r["planned"]>0 or d["options"].get("allow_unplanned") or allow:
        print(r["id"], r["registered"], r["planned"], r["title"], sep="\t")' "$PLAN" "$allowed")
  ((${#MENU[@]})) || fail "No role available in the plan"
  print_menu() {
    msg ""; msg "Cluster: $(python3 -c 'import json,sys;print(json.loads(sys.argv[1])["cluster_name"])' "$PLAN")   this machine: $MY_HOST ($MY_IP, $OS_DESC)"
    msg "Roles (registered/planned):"
    local i=0 line id reg plan title mark
    for line in "${MENU[@]}"; do
      i=$((i + 1)); IFS=$'\t' read -r id reg plan title <<<"$line"
      mark=""; if ((plan > 0 && reg >= plan)); then mark=" (full)"; fi
      printf '  %2d) %-16s %s/%s%s  %s\n' "$i" "$id" "$reg" "${plan/#0/-}" "$mark" "$title" >&2
    done
    msg ""
  }
  if ((LIST)); then print_menu; exit 0; fi

  if [[ -z "$ROLES_ARG" && -n "$allowed" && "$EXPORT_MODE" != all ]]; then
    ROLES_ARG="$allowed"   # script exported for exactly these tools
  fi
  if [[ -z "$ROLES_ARG" && -n "$NODE_TOKEN" ]]; then
    ROLES_ARG=""  # already registered earlier: re-run with the same roles
  elif [[ -z "$ROLES_ARG" ]]; then
    print_menu
    [[ -r /dev/tty ]] || fail "No role selected: use --role"
    read -r -p "Roles for this machine (numbers or names, comma separated): " pick </dev/tty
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
        HARDEN=yes; msg "Hardening is on by default (use --no-harden to skip it)"
      else
        msg ""
        msg "CIS Ubuntu Level $CIS_LEVEL hardening before installing: SSH, auditd, sysctl, UFW firewall (only the ports"
        msg "the roles need), fail2ban, automatic security updates, removal of unused services. Backed up, undo with siem-hardening-undo."
        read -r -p "Apply hardening to this machine? [Y/n] " a </dev/tty
        [[ "$a" =~ ^[nN] ]] && HARDEN=no || HARDEN=yes
      fi
    fi
    # Optional host firewall (nftables allow-list), off unless chosen
    if [[ "$FIREWALL" == ask ]]; then
      if ((YES)) || [[ ! -r /dev/tty ]]; then FIREWALL=no; else
        msg ""
        msg "Optional host firewall: only the cluster, the log sources and your admin network may reach this machine's ports."
        read -r -p "Turn on the nftables allow-list? [y/N] " a </dev/tty
        [[ "$a" =~ ^[yY] ]] && FIREWALL=yes || FIREWALL=no
      fi
    fi
    if [[ "$FIREWALL" == yes && -z "$ADMIN_CIDR" ]]; then
      if ((YES)) || [[ ! -r /dev/tty ]]; then
        ADMIN_CIDR="${SSH_CLIENT%% *}"; [[ -n "$ADMIN_CIDR" ]] && ADMIN_CIDR="$ADMIN_CIDR/32"
      else
        read -r -p "Admin network allowed to reach SSH and the web UIs (CIDR) [${SSH_CLIENT%% *}/32]: " ADMIN_CIDR </dev/tty
        [[ -n "$ADMIN_CIDR" ]] || ADMIN_CIDR="${SSH_CLIENT%% *}/32"
      fi
    fi
    [[ "$FIREWALL" =~ ^(yes|no)$ ]] || fail "--firewall: answer yes or no"
    if [[ "$FIREWALL" == yes ]]; then
      python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$ADMIN_CIDR" 2>/dev/null \
        || fail "--admin-cidr must be a network such as 10.10.0.0/24 (got '$ADMIN_CIDR')"
    fi
    # Logs of this machine: send them to the SIEM or not, and through which forwarder
    mapfile -t FWDS < <(python3 -c 'import json,sys;print("\n".join(json.loads(sys.argv[1]).get("forwarders",[])))' "$PLAN" | grep .)
    if [[ "$SHIP_LOGS" == ask ]]; then
      if ((YES)) || [[ ! -r /dev/tty ]]; then SHIP_LOGS=yes; else
        read -r -p "Send this machine's logs to the SIEM? (Y/n) " a </dev/tty
        [[ "$a" =~ ^[nN] ]] && SHIP_LOGS=no || SHIP_LOGS=yes
      fi
    fi
    if [[ "$SHIP_LOGS" == yes && "$FORWARDER" == ask ]]; then
      FORWARDER=auto
      if ((${#FWDS[@]})) && ((YES == 0)) && [[ -r /dev/tty ]]; then
        msg "Choose the log path: 0) through the queue, forwarder chosen automatically (recommended)"
        for i in "${!FWDS[@]}"; do msg "  $((i + 1))) through forwarder ${FWDS[$i]}"; done
        msg "  d) straight to Wazuh, no queue"
        read -r -p "Choice [0]: " a </dev/tty
        if [[ "$a" =~ ^[0-9]+$ ]] && ((a >= 1 && a <= ${#FWDS[@]})); then FORWARDER="${FWDS[$((a - 1))]}"; fi
        [[ "$a" == d ]] && FORWARDER=direct
      fi
    fi
    [[ "$SHIP_LOGS" =~ ^(yes|no)$ ]] || fail "--ship-logs accepts yes or no"
    [[ "$SHIP_LOGS" == no ]] && FORWARDER=direct
    ((YES)) || {
      read -r -p "Install [$ROLES_ARG] on $MY_HOST ($MY_IP)? (y/N) " a </dev/tty
      [[ "$a" =~ ^[yY] ]] || fail "Cancelled"
    }
    body="$(python3 -c 'import json,sys,socket
print(json.dumps({"hostname":sys.argv[1],"ip":sys.argv[2],"os":sys.argv[3],
  "fqdn":socket.getfqdn(),"roles":[r for r in sys.argv[4].split(",") if r],
  "deploy_mode":sys.argv[5], "versions":sys.argv[11], "sources":[x for x in sys.argv[12].split(",") if x],
  "log_shipping":{"enabled":sys.argv[9]=="yes","via":sys.argv[10]},
  "hardening":{"enabled":sys.argv[6]=="yes","level":int(sys.argv[7]),"ssh_key_only":sys.argv[8]=="1"},
  "firewall":{"enabled":sys.argv[13]=="yes","admin_cidr":sys.argv[14]}}))' \
      "$MY_HOST" "$MY_IP" "$OS_DESC" "$ROLES_ARG" "$DEPLOY_MODE" "$HARDEN" "$CIS_LEVEL" "$SSH_KEY_ONLY" \
      "$SHIP_LOGS" "$FORWARDER" "$VERSIONS" "$SOURCES" "$FIREWALL" "$ADMIN_CIDR")"
    REG="$(http_json POST /api/v1/register "$body")" || fail "Refused by the bootstrap server: $(detail <<<"$REG")"
    (umask 077; python3 -c 'import json,sys
d=json.loads(sys.argv[1]); d["my_ip"]=sys.argv[2]; d["my_host"]=sys.argv[3]
print(json.dumps(d, indent=2))' "$REG" "$MY_IP" "$MY_HOST" >"$SIEM_ETC/node.json")
    NODE_ID="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["node_id"])' "$SIEM_ETC/node.json")"
    NODE_TOKEN="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["node_token"])' "$SIEM_ETC/node.json")"
    (umask 077; printf 'NODE_ID=%q\nNODE_TOKEN=%q\nBOOT_URL=%q\n' "$NODE_ID" "$NODE_TOKEN" "$BOOT_URL" >"$SIEM_ETC/node.env")
  fi
  unset INSTALL_TOKEN
fi
[[ -n "$NODE_TOKEN" ]] || fail "This machine is not registered"

extract_bundle
# shellcheck source=lib/common.sh
source "$SIEM_HOME/bundle/lib/common.sh"
# shellcheck source=lib/ha.sh
source "$SIEM_HOME/bundle/lib/ha.sh"
# shellcheck source=lib/runner.sh
source "$SIEM_HOME/bundle/lib/runner.sh"
# shellcheck source=versions.env
source "$SIEM_HOME/bundle/versions.env"
mkdir -p "$SIEM_STATE" "$SIEM_LOG_DIR"
export BOOT_URL NODE_ID NODE_TOKEN SIEM_CA

# Version mode. The one recorded at registration wins, so a re-run keeps the same mode.
VERSIONS="$(json_get "$SIEM_ETC/node.json" "d.get('versions') or '$VERSIONS'")"
if [[ "$VERSIONS" == latest ]]; then
  # shellcheck source=lib/versions-latest.sh
  source "$SIEM_HOME/bundle/lib/versions-latest.sh"
  resolve_latest_versions
  report warn "Version mode latest (untested): ${_LATEST_SUMMARY}"
  publish_fact versions "latest stable (untested): ${_LATEST_SUMMARY}"
else
  publish_fact versions "pinned (tested): Kafka $KAFKA_VERSION, Wazuh $WAZUH_MAJOR, OpenBao $OPENBAO_VERSION, Keycloak ${KEYCLOAK_IMAGE##*:}, Velociraptor $VELOCIRAPTOR_VERSION"
fi
# Versions found on the running cluster (a cluster extended months later, after its components were upgraded):
# a new Wazuh agent must never be newer than the managers, so it takes the managers' version.
# Wazuh branch of the cluster (plan option wazuh_major, fixed before the first Wazuh machine registered)
if [[ "$(json_get "$SIEM_ETC/node.json" "str(d['options'].get('wazuh_major') or '4.14')")" == 5* ]]; then
  # read by the role scripts sourced later
  WAZUH_MAJOR="$WAZUH5_MAJOR"
  # shellcheck disable=SC2034
  WAZUH_INSTALL_URL="$WAZUH5_INSTALL_URL"
  # shellcheck disable=SC2034
  WAZUH_AGENT_VERSION="$WAZUH5_AGENT_VERSION"
  # shellcheck disable=SC2034
  WAZUH_APT_REPO="$WAZUH5_APT_REPO"
fi
LIVE_WAZUH="$(json_get "$SIEM_ETC/node.json" "(d['options'].get('live_versions') or {}).get('wazuh','')")"
if [[ -n "$LIVE_WAZUH" && "${LIVE_WAZUH%%.*}" != "${WAZUH_MAJOR%%.*}" ]]; then
  die "live_versions.wazuh '$LIVE_WAZUH' is not a Wazuh ${WAZUH_MAJOR%%.*}.x version, but the cluster runs Wazuh $WAZUH_MAJOR (option wazuh_major)"
elif [[ "$LIVE_WAZUH" =~ ^4\.[0-9]+\.[0-9]+$ ]]; then
  # shellcheck disable=SC2034
  WAZUH_AGENT_VERSION="${LIVE_WAZUH}-1"
  WAZUH_MAJOR="${LIVE_WAZUH%.*}"
  note "The cluster's Wazuh managers run $LIVE_WAZUH: Wazuh agents on this machine use that version"
elif [[ "$LIVE_WAZUH" =~ ^5\.[0-9]+\.[0-9]+$ ]]; then
  # shellcheck disable=SC2034
  WAZUH_AGENT_VERSION="${LIVE_WAZUH}*"
  note "The cluster's Wazuh managers run $LIVE_WAZUH: Wazuh agents on this machine use that version"
elif [[ -n "$LIVE_WAZUH" ]]; then
  die "live_versions.wazuh '$LIVE_WAZUH' is not a Wazuh version such as 4.14.12 or 5.0.0"
fi

mapfile -t MY_ROLES < <(json_get "$SIEM_ETC/node.json" "chr(10).join(d['order'])")
say "Machine $MY_HOST ($MY_IP) installs these roles in order: ${MY_ROLES[*]}"
report info "Starting install on $MY_HOST ($OS_DESC): ${MY_ROLES[*]}"

# The "common" role (time sync, base tools) always runs first
for r in "${MY_ROLES[@]}"; do
  run_role "$r" || exit 1
done

if ((NO_WAIT)) && [[ ! -d /run/systemd/system ]]; then
  ok "Roles installed on this machine (no systemd here: run the installer again without --no-wait to finish it)."
  exit 0
fi
if ((NO_WAIT)); then
  # Keep reporting the health checks until the cluster passes, then finalize (siem-finish timer, self-removing)
  cat >/etc/systemd/system/siem-finish.service <<UNIT
[Unit]
Description=Build Open SIEM: report health until the cluster completes, then finalize this node
After=network-online.target
[Service]
Type=oneshot
ExecStart=/bin/bash $SIEM_HOME/bundle/lib/finish-later.sh
UNIT
  cat >/etc/systemd/system/siem-finish.timer <<'UNIT'
[Unit]
Description=Build Open SIEM: finalize this node once the cluster completes
[Timer]
OnBootSec=2min
OnUnitActiveSec=2min
[Install]
WantedBy=timers.target
UNIT
  chmod 644 /etc/systemd/system/siem-finish.service /etc/systemd/system/siem-finish.timer
  systemctl daemon-reload && systemctl enable --now siem-finish.timer >/dev/null
  ok "Roles installed on this machine. It reports its health every 2 minutes until the whole cluster passes, then finalizes itself."
  exit 0
fi
wait_cluster_complete || exit 1
finalize_node
