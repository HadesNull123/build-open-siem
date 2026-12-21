#!/usr/bin/env bash
# Red/blue exercises: MITRE Caldera (Apache 2.0, port 8890), ATT&CK Navigator (Apache 2.0, port 4200),
# Atomic Red Team (MIT, library of sample attack techniques in /opt/atomic-red-team).
# Only run attack techniques on machines approved for exercises.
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
  wait_port 8890 900 || die "Caldera did not open port 8890"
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
  publish_fact atomic_red_team "/opt/atomic-red-team on $(my_ip) (use with Invoke-AtomicRedTeam or the Caldera plugin)"
}
role_health() {
  hc_svc caldera
  hc_port 8890
  hc_http "ATT&CK Navigator answers" http://127.0.0.1:4200/
  hc "Atomic Red Team library present" test -d /opt/atomic-red-team/atomics
  integration "Caldera/Atomic -> Wazuh (detection coverage)" purple-team wazuh-server manual \
    "Run an operation in Caldera and compare the Wazuh alerts per ATT&CK technique in Navigator"
}
