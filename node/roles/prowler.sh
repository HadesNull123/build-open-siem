#!/usr/bin/env bash
# Prowler (Apache 2.0): kiểm tra cấu hình AWS/Azure/GCP/Kubernetes theo CIS, chạy hằng ngày.
# Chỉ đưa phát hiện FAIL mức High/Critical thành JSON lines cho Wazuh agent đọc.
# Thông tin đăng nhập cloud đặt trong /etc/siem-prowler.env (chỉ cấp quyền đọc), xem README.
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
# Nhà cung cấp cần quét, cách nhau dấu cách: aws azure gcp kubernetes
PROWLER_PROVIDERS="kubernetes"
# Với aws: dùng AWS_PROFILE hoặc AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY của user chỉ có quyền SecurityAudit
# Với kubernetes: KUBECONFIG trỏ tới file kubeconfig chỉ đọc
KUBECONFIG=/root/.kube/config
ENV
  chmod 600 /etc/siem-prowler.env
  cat >/usr/local/sbin/siem-prowler-scan <<'SH'
#!/usr/bin/env bash
# Chạy Prowler cho từng nhà cung cấp, rồi tách phát hiện FAIL mức High/Critical thành JSON lines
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
    warn "Không có systemd: lập lịch bằng cron"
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
  hc "Prowler chạy được (prowler -v)" prowler -v
  if has_systemd; then
    hc "lịch quét hằng ngày đã bật" systemctl is-enabled --quiet siem-prowler.timer
  else
    hc "lịch quét hằng ngày đã cài (cron)" test -f /etc/cron.d/siem-prowler
  fi
  hc "script quét và file cấu hình có sẵn" test -x /usr/local/sbin/siem-prowler-scan -a -f /etc/siem-prowler.env
}
