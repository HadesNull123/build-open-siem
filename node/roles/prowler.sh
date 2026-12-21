#!/usr/bin/env bash
# Prowler (Apache 2.0): daily CIS checks of AWS/Azure/GCP/Kubernetes configuration.
# Only FAIL findings of High/Critical severity are written as JSON lines for the Wazuh agent to read.
# Cloud credentials go in /etc/siem-prowler.env (read-only permissions), see the README.
# shellcheck disable=SC2034
STEPS=(venv install schedule agent_config)
V=/opt/prowler

s_venv() {
  apt_install python3-venv python3-dev build-essential
  [[ -x "$V/bin/python" ]] || python3 -m venv "$V"
  "$V/bin/pip" install -q --upgrade pip
}

s_install() {
  "$V/bin/pip" install -q "prowler==${PROWLER_VERSION}"
  ln -sfn "$V/bin/prowler" /usr/local/bin/prowler
  prowler -v
}

s_schedule() {
  mkdir -p /var/log/prowler
  [[ -f /etc/siem-prowler.env ]] || cat >/etc/siem-prowler.env <<'ENV'
# Providers to scan, space separated: aws azure gcp kubernetes
PROWLER_PROVIDERS="kubernetes"
# For aws: AWS_PROFILE or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY of a user with the SecurityAudit policy only
# For kubernetes: KUBECONFIG pointing to a read-only kubeconfig file
KUBECONFIG=/root/.kube/config
ENV
  chmod 600 /etc/siem-prowler.env
  cat >/usr/local/sbin/siem-prowler-scan <<'SH'
#!/usr/bin/env bash
# Run Prowler for each provider, then split FAIL findings of High/Critical severity into JSON lines
set -uo pipefail
set -a; . /etc/siem-prowler.env; set +a
out=/var/log/prowler; ts=$(date -u +%Y%m%d%H%M)
for p in $PROWLER_PROVIDERS; do
  /usr/local/bin/prowler "$p" --output-formats json-ocsf --output-directory "$out/raw" \
    --output-filename "prowler-$p-$ts" --status FAIL --severity high critical --ignore-exit-code-3 || true
done
python3 - "$out" "$ts" <<'PY'
import glob, json, os, sys
out, ts = sys.argv[1], sys.argv[2]
with open(os.path.join(out, "findings.jsonl"), "a") as w:
    for f in glob.glob(os.path.join(out, "raw", f"*{ts}*.ocsf.json")):
        try:
            data = json.load(open(f))
        except Exception:
            continue
        for item in data if isinstance(data, list) else [data]:
            item["siem_source"] = "prowler"
            w.write(json.dumps(item) + "\n")
PY
find "$out/raw" -type f -mtime +30 -delete
SH
  chmod 750 /usr/local/sbin/siem-prowler-scan
  cat >/etc/systemd/system/siem-prowler.service <<'UNIT'
[Unit]
Description=Prowler scan (siem-installer)
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/siem-prowler-scan
UNIT
  cat >/etc/systemd/system/siem-prowler.timer <<'UNIT'
[Unit]
Description=Prowler daily scan
[Timer]
OnCalendar=*-*-* 02:30:00
RandomizedDelaySec=1800
Persistent=true
[Install]
WantedBy=timers.target
UNIT
  if has_systemd; then systemctl daemon-reload; systemctl enable --now siem-prowler.timer; else
    echo '30 2 * * * root /usr/local/sbin/siem-prowler-scan' >/etc/cron.d/siem-prowler
    warn "No systemd: scheduling with cron"
  fi
}

s_agent_config() {
  agent_dropin prowler <<'XML'
  <localfile>
    <log_format>json</log_format>
    <location>/var/log/prowler/findings.jsonl</location>
  </localfile>
XML
}

role_health() {
  hc "Prowler runs (prowler -v)" prowler -v
  if has_systemd; then
    hc "daily scan timer enabled" systemctl is-enabled --quiet siem-prowler.timer
  else
    hc "daily scan installed (cron)" test -f /etc/cron.d/siem-prowler
  fi
  hc "scan script and configuration file present" test -x /usr/local/sbin/siem-prowler-scan -a -f /etc/siem-prowler.env
}
