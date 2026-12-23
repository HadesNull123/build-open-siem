#!/usr/bin/env bash
# Build Open SIEM: install the bootstrap server with Docker in one command.
#
#   sudo ./install-bootstrap.sh                       # inside the cloned source tree
#   sudo ./install-bootstrap.sh --preset medium --url https://10.0.0.5:8443
#
# The script installs Docker if missing, builds the image, initialises the cluster (CA, install password,
# random web accounts), starts the container, unlocks it and prints the login details ONCE on screen.
# No password is written to disk: the server keeps only hashes, and secrets in the DB are encrypted with
# the vault passphrase, which only lives in the container's memory.
#
# Options:
#   --url URL          address the nodes use to reach the server (default https://<main IP>:<port>)
#   --port N           HTTPS port on this machine (default 8443)
#   --name NAME        cluster name (default siem)
#   --preset P         size tier lab | small | medium | large (default small): pre-fills the machine counts
#   --package P        minimal | full | custom (default minimal): the tools pre-selected in the wizard
#   --no-wizard        apply the preset and package at once instead of finishing the plan in the setup wizard
#   --plan FILE        your own cluster plan (plan.json) instead of --preset
#   --admin-user U     choose the admin username (random by default)
#   --trusted-cidr N   log-source network: agents, syslog, decoys (default 10.0.0.0/8)
#   --cluster-cidr N   network of the SIEM's own machines: cluster ports (indexer, Kafka...) only accept it
#   --admin-cidr N     administrators' network: web UIs, admin APIs and SSH
#   --test-mode        enable the selftest role to try the install flow
#   --src DIR          source directory (default: the directory of this script, or a clone of --repo)
#   --repo URL --ref R where to get the source when the script runs on its own (curl | bash)
#   --reinit           delete the existing data and initialise again from scratch
#   --restore FILE     start a bootstrap server for a cluster installed earlier, from its handover package (to add
#                      modules months later); asks for the package passphrase. --wazuh-version X.Y.Z if the
#                      managers' API cannot be reached from here
#   --unlock           only unlock the running container (after a reboot)
#   --uninstall        stop the container, delete the data volume and the image (after the handover export)
#   --no-harden        skip the baseline hardening of this machine (on by default; asked [Y/n] when interactive)
#   --harden           harden without asking
set -Eeuo pipefail
umask 077

PORT=8443 URL="" NAME="siem" PRESET="small" PACKAGE="minimal" WIZARD=1 PLAN="" ADMIN_USER="" TEST_MODE=0 REINIT=0 ACTION=install HARDEN=ask RESTORE="" WAZUH_VERSION="" NETS=()
SRC="" REPO="${SIEM_REPO:-https://github.com/HadesNull123/build-open-siem.git}" REF="${SIEM_REF:-main}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) URL="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --preset) PRESET="$2"; shift 2 ;;
    --plan) PLAN="$2"; shift 2 ;;
    --package) PACKAGE="$2"; shift 2 ;;
    --no-wizard) WIZARD=0; shift ;;
    --admin-user) ADMIN_USER="$2"; shift 2 ;;
    --test-mode) TEST_MODE=1; shift ;;
    --src) SRC="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --ref) REF="$2"; shift 2 ;;
    --reinit) REINIT=1; shift ;;
    --restore) RESTORE="$2"; shift 2 ;;
    --trusted-cidr|--cluster-cidr|--admin-cidr) NETS+=("$1" "$2"); shift 2 ;;
    --wazuh-version) WAZUH_VERSION="$2"; shift 2 ;;
    --unlock) ACTION=unlock; shift ;;
    --uninstall) ACTION=uninstall; shift ;;
    --harden) HARDEN=yes; shift ;;
    --no-harden) HARDEN=no; shift ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "Invalid option: $1" >&2; exit 2 ;;
  esac
done

say() { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
die() { printf '\033[1;31mError:\033[0m %s\n' "$*" >&2; exit 1; }
[[ "$(id -u)" == 0 ]] || die "Run as root (sudo)"
[[ "$PRESET" =~ ^(lab|small|medium|large)$ ]] || die "--preset must be lab, small, medium or large"
[[ "$PACKAGE" =~ ^(minimal|full|custom)$ ]] || die "--package must be minimal, full or custom"
[[ "$PORT" =~ ^[0-9]+$ ]] || die "--port must be a number"
if [[ -n "$PLAN" ]]; then [[ -r "$PLAN" ]] || die "Cannot read $PLAN"; PLAN="$(realpath "$PLAN")"; fi
if [[ -n "$RESTORE" ]]; then [[ -r "$RESTORE" ]] || die "Cannot read $RESTORE"; RESTORE="$(realpath "$RESTORE")"; fi

# ------------------------------------------------------------------ Docker
install_docker() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then return; fi
  command -v apt-get >/dev/null 2>&1 || die "No apt-get: install Docker Engine and Docker Compose v2 first"
  say "Installing Docker (docker.io + docker-compose-v2 from the OS repositories)"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  command -v docker >/dev/null 2>&1 || apt-get install -y -qq docker.io >/dev/null
  docker compose version >/dev/null 2>&1 \
    || apt-get install -y -qq docker-compose-v2 >/dev/null 2>&1 \
    || apt-get install -y -qq docker-compose-plugin >/dev/null 2>&1 \
    || die "Could not install Docker Compose v2. See https://docs.docker.com/engine/install/"
  command -v systemctl >/dev/null 2>&1 && systemctl enable --now docker >/dev/null 2>&1 || true
  docker info >/dev/null 2>&1 || die "The Docker daemon is not running"
}

# ------------------------------------------------------------------ source
find_src() {
  if [[ -z "$SRC" ]]; then
    local here; here="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
    if [[ -n "$here" && -f "$here/Dockerfile" && -d "$here/server" ]]; then SRC="$here"; fi
  fi
  if [[ -z "$SRC" ]]; then
    SRC=/opt/build-open-siem
    command -v git >/dev/null 2>&1 || { apt-get update -qq && apt-get install -y -qq git >/dev/null; }
    if [[ -d "$SRC/.git" ]]; then
      say "Updating the source in $SRC"; git -C "$SRC" fetch -q --tags origin && git -C "$SRC" checkout -q "$REF"
    else
      say "Downloading the source from $REPO ($REF)"; git clone -q --branch "$REF" "$REPO" "$SRC"
    fi
  fi
  [[ -f "$SRC/docker-compose.yml" ]] || die "docker-compose.yml not found in $SRC"
}

dc() { docker compose --project-directory "$SRC" -f "$SRC/docker-compose.yml" "$@"; }

wait_healthy() {
  local _i
  for _i in $(seq 1 60); do
    if dc exec -T bootstrap python -c "import ssl,urllib.request as u; c=ssl.create_default_context(); c.check_hostname=False; c.verify_mode=ssl.CERT_NONE; u.urlopen('https://127.0.0.1:8443/healthz', context=c, timeout=3)" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}

wait_locked() {
  local _i
  for _i in $(seq 1 60); do
    [[ "$(docker inspect -f '{{.State.Running}}' siem-bootstrap 2>/dev/null)" == true ]] && return 0
    sleep 1
  done
  die "Container siem-bootstrap is not running: docker logs siem-bootstrap"
}

detect_ip() {
  ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<=NF;i++) if ($i=="src") {print $(i+1); exit}}'
}

export SIEM_PORT="$PORT"

case "$ACTION" in
  unlock)
    find_src; wait_locked
    say "Enter the vault passphrase (printed at install time) to unlock"
    dc exec bootstrap siemctl unlock
    exit 0 ;;
  uninstall)
    find_src

    read -r -p "Delete the bootstrap container, its data volume and its image? Type 'delete' to confirm: " ok
    [[ "$ok" == delete ]] || die "Cancelled"
    dc down -v --rmi local
    say "Deleted. The bootstrap server holds no cluster data any more."
    exit 0 ;;
esac

install_docker

find_src

# Baseline hardening of this machine, on by default
if [[ "$HARDEN" == ask ]]; then
  HARDEN=yes
  if [[ -r /dev/tty && -t 0 ]]; then
    read -r -p "Harden this machine (sysctl, SSH, UFW, audit, automatic updates, Docker daemon)? [Y/n] " a </dev/tty || a=""
    [[ "$a" =~ ^[nN] ]] && HARDEN=no
  fi
fi
if [[ "$HARDEN" == yes ]]; then bash "$SRC/server/harden-host.sh" "$PORT"; else say "Skipping host hardening (--no-harden)"; fi
say "Building the bootstrap server image"
dc build -q bootstrap

if dc run --rm -T --entrypoint test bootstrap -f /var/lib/siem-bootstrap/plan.json 2>/dev/null; then
  if [[ "$REINIT" == 1 ]]; then
    say "Deleting the existing data (--reinit)"
    dc down -v
  else
    say "The cluster was initialised before: restarting and unlocking only"
    dc up -d bootstrap
    wait_locked
    dc exec bootstrap siemctl unlock
    wait_healthy && say "Bootstrap server is running" || die "The server does not respond: docker logs siem-bootstrap"
    exit 0
  fi
fi

[[ -n "$URL" ]] || { ip_addr="$(detect_ip)"; [[ -n "$ip_addr" ]] || die "Cannot detect the IP, use --url"; URL="https://${ip_addr}:${PORT}"; }
[[ "$URL" =~ ^https://[^/]+$ ]] || die "--url must look like https://IP-or-name:port"

# Random passphrase: it only lives in this shell's variable and in the container's memory.
PASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
init_args=(init --yes --url "$URL" --name "$NAME" --passphrase-file -)
run_args=(--rm -T)
if [[ -n "$PLAN" ]]; then
  init_args+=(--plan /run/plan.json); run_args+=(-v "$PLAN:/run/plan.json:ro")
else
  init_args+=(--preset "$PRESET" --package "$PACKAGE")
  [[ "$WIZARD" == 1 ]] && init_args+=(--wizard)
fi
[[ -n "$ADMIN_USER" ]] && init_args+=(--admin-user "$ADMIN_USER")
[[ "$TEST_MODE" == 1 ]] && init_args+=(--test-mode)
init_args+=("${NETS[@]}")
RESTORE_DIR=""
if [[ -n "$RESTORE" ]]; then
  # The package and its passphrase reach the container (user siem, uid 10001) through a private folder that is
  # deleted right after
  [[ -r /dev/tty ]] || die "--restore asks for the package passphrase: run it in a terminal"
  read -r -s -p "Passphrase of the handover package: " pkgpw </dev/tty; echo
  RESTORE_DIR="$(mktemp -d)"; chmod 700 "$RESTORE_DIR"
  trap 'rm -rf "$RESTORE_DIR"' EXIT
  cp "$RESTORE" "$RESTORE_DIR/handover.enc"
  (umask 077; printf '%s' "$pkgpw" >"$RESTORE_DIR/pkgpass"); unset pkgpw
  chown -R 10001:10001 "$RESTORE_DIR"
  init_args=(restore --yes --url "$URL" --package /run/restore/handover.enc --package-passphrase-file /run/restore/pkgpass
             --passphrase-file -)
  [[ -n "$WAZUH_VERSION" ]] && init_args+=(--wazuh-version "$WAZUH_VERSION")
  [[ -n "$ADMIN_USER" ]] && init_args+=(--admin-user "$ADMIN_USER")
  run_args=(--rm -T -v "$RESTORE_DIR:/run/restore:ro")
fi

if [[ -n "$RESTORE" ]]; then say "Restoring the cluster from $(basename "$RESTORE") at $URL"
else say "Initialising cluster '$NAME' (${PLAN:-$PRESET}) at $URL"; fi
# --rm: the init container is deleted right away together with its log, so the printed passwords do not stay in Docker's logs.
printf '%s' "$PASS" | dc run "${run_args[@]}" bootstrap "${init_args[@]}"
[[ -n "$RESTORE_DIR" ]] && rm -rf "$RESTORE_DIR"

say "Starting the container and unlocking it"
dc up -d bootstrap
wait_locked
printf '%s' "$PASS" | dc exec -T bootstrap siemctl unlock --passphrase-file -
wait_healthy || die "The server does not respond: docker logs siem-bootstrap"

cat <<MSG

========================================================================
The bootstrap server is running in Docker (container siem-bootstrap).
Web UI:  ${URL}/login   (sign in with the admin account printed above)

VAULT PASSPHRASE (shown only once, keep it in a password manager):
    ${PASS}
You need this passphrase every time the container restarts:
    sudo $SRC/install-bootstrap.sh --unlock
and to export the handover package:
    docker exec -it siem-bootstrap siemctl export --out /var/lib/siem-bootstrap/exports/handover.tar.gz.enc
    docker cp siem-bootstrap:/var/lib/siem-bootstrap/exports ./siem-handover
When you are done, remove everything:  sudo $SRC/install-bootstrap.sh --uninstall
========================================================================
MSG
unset PASS
