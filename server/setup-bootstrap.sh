#!/usr/bin/env bash
# Install the bootstrap server on Ubuntu 24.04: Python venv in /opt/build-open-siem, the `siemctl` command,
# and a systemd unit. The unit reads the vault passphrase from a credential file you create just before
# starting it; the file is deleted after it has been read.
set -euo pipefail
[[ "$(id -u)" == 0 ]] || { echo "Run as root (sudo)"; exit 1; }
SRC="$(cd "$(dirname "$0")/.." && pwd)"
DEST=/opt/build-open-siem
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 python3-venv openssl ca-certificates >/dev/null
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' \
  || { echo "Python 3.11+ is required (use Ubuntu 24.04 for the bootstrap server)"; exit 1; }
install -d -m 755 "$DEST"
cp -a "$SRC/server" "$SRC/node" "$DEST/"
python3 -m venv "$DEST/venv"
"$DEST/venv/bin/pip" install -q --upgrade pip
"$DEST/venv/bin/pip" install -q -r "$DEST/server/requirements.txt"
cat >/usr/local/bin/siemctl <<SH
#!/bin/sh
export SIEM_NODE_DIR=$DEST/node
exec $DEST/venv/bin/python $DEST/server/siemctl "\$@"
SH
chmod 755 /usr/local/bin/siemctl
cat >/etc/systemd/system/siem-bootstrap.service <<UNIT
[Unit]
Description=Build Open SIEM bootstrap server
After=network-online.target
[Service]
# Before 'systemctl start', write the vault passphrase to /run/siem-bootstrap.pass (mode 600).
# The server reads it once and deletes it; the passphrase then only lives in memory.
ExecStart=/usr/local/bin/siemctl serve --passphrase-file /run/siem-bootstrap.pass --delete-passphrase-file
Restart=no
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/siem-bootstrap /run
PrivateTmp=true
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload 2>/dev/null || true
echo "Installed. Next: sudo siemctl init   then   sudo siemctl serve"
