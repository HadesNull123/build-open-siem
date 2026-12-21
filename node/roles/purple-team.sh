#!/usr/bin/env bash
# Diễn tập đỏ xanh: MITRE Caldera (Apache 2.0, cổng 8890), ATT&CK Navigator (Apache 2.0, cổng 4200),
# Atomic Red Team (MIT, thư viện kỹ thuật tấn công mẫu tại /opt/atomic-red-team).
# Chỉ chạy kỹ thuật tấn công trên máy được phép diễn tập.
# shellcheck disable=SC2034
STEPS=(docker packages caldera navigator atomic)
s_docker() { install_docker; }
s_packages() { apt_install python3-venv python3-dev build-essential nodejs npm golang-go upx-ucl; }
s_caldera() {
  local tag="$CALDERA_TAG" d=/opt/caldera
  [[ "$tag" == auto ]] && tag="$(git_latest_tag "$CALDERA_REPO" "$CALDERA_TAG_PATTERN")"
  [[ -d "$d/.git" ]] || git clone -q --recursive --branch "$tag" "$CALDERA_REPO" "$d"
  [[ -x "$d/venv/bin/python" ]] || python3 -m venv "$d/venv"
  "$d/venv/bin/pip" install -q -r "$d/requirements.txt"
  local red blue
  red="$(need_secret purple-team/caldera_red_password 24)"; blue="$(need_secret purple-team/caldera_blue_password 24)"
  python3 - "$d" "$red" "$blue" <<'PY'
import sys
d, red, blue = sys.argv[1:]
src = open(f"{d}/conf/default.yml").read().splitlines()
out = []
for line in src:
    if line.startswith("port:"): line = "port: 8890"
    if line.strip().startswith("red:") and "users" not in line: line = f"    red: {red}"
    if line.strip().startswith("blue:") and "users" not in line: line = f"    blue: {blue}"
    out.append(line)
open(f"{d}/conf/local.yml", "w").write("\n".join(out) + "\n")
PY
  chmod 600 "$d/conf/local.yml"
  id caldera >/dev/null 2>&1 || useradd --system --home-dir "$d" --shell /usr/sbin/nologin caldera
  chown -R caldera:caldera "$d"
  cat >/etc/systemd/system/caldera.service <<UNIT
[Unit]
Description=MITRE Caldera (siem-installer)
After=network-online.target
[Service]
User=caldera
WorkingDirectory=$d
ExecStart=$d/venv/bin/python server.py --build
Restart=on-failure
[Install]
WantedBy=multi-user.target
UNIT
  svc_start caldera
  wait_port 8890 900 || die "Caldera chưa mở cổng 8890"
  publish_fact caldera_url "http://$(my_ip):8890/ (user red/blue, secrets/purple-team/*)"
}
s_navigator() {
  docker build -q -t siem/attack-navigator "${NAVIGATOR_REPO}#master" >/dev/null
  docker rm -f attack-navigator >/dev/null 2>&1 || true
  docker run -d --name attack-navigator --restart unless-stopped -p 4200:80 --security-opt no-new-privileges siem/attack-navigator
  publish_fact attack_navigator_url "http://$(my_ip):4200/"
}
s_atomic() {
  [[ -d /opt/atomic-red-team/.git ]] || git clone -q --depth 1 "$ATOMIC_REPO" /opt/atomic-red-team
  publish_fact atomic_red_team "/opt/atomic-red-team trên $(my_ip) (dùng với Invoke-AtomicRedTeam hoặc plugin Caldera)"
}
role_health() {
  hc_svc caldera
  hc_port 8890
  hc_http "ATT&CK Navigator trả lời" http://127.0.0.1:4200/
  hc "thư viện Atomic Red Team có sẵn" test -d /opt/atomic-red-team/atomics
  integration "Caldera/Atomic -> Wazuh (đo độ phủ phát hiện)" purple-team wazuh-server manual \
    "Chạy operation trong Caldera, đối chiếu cảnh báo Wazuh theo kỹ thuật ATT&CK trên Navigator"
}
