#!/usr/bin/env bash
# End-to-end test with three Ubuntu 24.04 containers against a local bootstrap server.
# Nodes: node-kafka (exported combined script kafka+prowler, CIS hardening), node-prowler (curl one-liner,
# prowler+selftest), node-selftest (exported single-role script). Requires Docker and Python 3.11+.
# The containers have no systemd: services run through the installer's fallback launcher and kernel-level
# hardening is recorded as skipped (test_mode).
#
# Usage: tests/e2e-containers.sh [docker-bridge-ip]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BR="${1:-172.17.0.1}"
WORK="$(mktemp -d /tmp/bos-e2e.XXXXXX)"
DATA="$WORK/boot"
PY="${PYTHON:-python3}"

cat >"$WORK/plan.json" <<JSON
{"roles": {"kafka": 1, "prowler": 1, "selftest": 2},
 "options": {"agent_on_all_nodes": false, "trusted_cidr": "172.16.0.0/12", "test_mode": true,
             "bootstrap_port_checks": true}}
JSON
(umask 077; "$PY" -c 'import secrets;print(secrets.token_urlsafe(24))' >"$WORK/vault.pass")
"$PY" "$ROOT/server/siemctl" --data "$DATA" init --url "https://$BR:8443" --name e2e --plan "$WORK/plan.json" \
  --yes --test-mode --passphrase-file "$WORK/vault.pass" | tee "$WORK/init.txt"
grep -A1 'MẬT KHẨU CÀI ĐẶT' "$WORK/init.txt" | tail -1 | tr -d ' ' >"$WORK/token"
PIN="$(grep -o "sha256//[^']*" "$WORK/init.txt" | head -1)"
"$PY" "$ROOT/server/siemctl" --data "$DATA" serve --passphrase-file "$WORK/vault.pass" >"$WORK/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER 2>/dev/null || true' EXIT
sleep 5
mkdir -p "$WORK/export"
"$PY" "$ROOT/server/siemctl" --data "$DATA" export-scripts --mode combined --roles kafka,prowler --harden yes --out-dir "$WORK/export"
"$PY" "$ROOT/server/siemctl" --data "$DATA" export-scripts --mode single --roles selftest --harden no --out-dir "$WORK/export"

IMG="${NODE_IMAGE:-ubuntu:24.04}"
for n in node-kafka node-prowler node-selftest; do docker rm -f "$n" >/dev/null 2>&1 || true; done
docker run -d --name node-kafka --hostname node-kafka -v "$WORK/token:/root/siem-token:ro" -v "$WORK/export:/export:ro" "$IMG" \
  bash -c 'apt-get update -qq && apt-get install -y -qq curl >/dev/null; SIEM_INSTALL_TOKEN_FILE=/root/siem-token bash /export/e2e-install-kafka-prowler.sh --role kafka --yes > /root/install.log 2>&1; sleep infinity'
docker run -d --name node-prowler --hostname node-prowler -v "$WORK/token:/root/siem-token:ro" "$IMG" \
  bash -c "apt-get update -qq && apt-get install -y -qq curl >/dev/null; curl -fsS -k --pinnedpubkey '$PIN' https://$BR:8443/install.sh -o /tmp/i.sh && SIEM_INSTALL_TOKEN_FILE=/root/siem-token bash /tmp/i.sh --role prowler,selftest --yes --no-harden > /root/install.log 2>&1; sleep infinity"
docker run -d --name node-selftest --hostname node-selftest -v "$WORK/token:/root/siem-token:ro" -v "$WORK/export:/export:ro" "$IMG" \
  bash -c 'apt-get update -qq && apt-get install -y -qq curl >/dev/null; SIEM_INSTALL_TOKEN_FILE=/root/siem-token bash /export/e2e-install-selftest.sh --yes > /root/install.log 2>&1; sleep infinity'

for _ in $(seq 1 120); do
  if "$PY" "$ROOT/server/siemctl" --data "$DATA" status >/dev/null 2>&1; then break; fi
  sleep 15
done
"$PY" "$ROOT/server/siemctl" --data "$DATA" status
echo "Secret check (must print nothing):"
sqlite3 "$DATA/state.db" "select message from events" | grep -F -f <(cat "$WORK/token") || true
echo "Work dir: $WORK"
