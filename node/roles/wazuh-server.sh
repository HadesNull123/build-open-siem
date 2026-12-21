#!/usr/bin/env bash
# Wazuh manager (server) + Filebeat. Node wazuh-1 là master, các node sau là worker.
# shellcheck disable=SC2034,SC2046
# shellcheck source=../lib/wazuh.sh
source "$SIEM_HOME/bundle/lib/wazuh.sh"
STEPS=(prepare wait_indexer install enrollment syslog_input local_rules integrations)
OSSEC=/var/ossec

s_prepare() { wazuh_prepare; }

s_wait_indexer() {
  note "Chờ cụm indexer khởi tạo xong"
  kv_wait wazuh/cluster_started 14400
}

s_install() {
  local name; name="$(role_name wazuh-server)"
  if [[ "$(role_ordinal wazuh-server)" != 1 ]]; then
    note "Chờ master wazuh-1 cài xong"
    kv_wait wazuh/server/wazuh-1/installed 14400
  fi
  if pkg_installed wazuh-manager && svc_active wazuh-manager; then
    echo "wazuh-manager đã cài và đang chạy"
  else
    local extra=()
    pkg_installed wazuh-manager && extra+=(-o)
    (cd "$W_DIR" && bash wazuh-install.sh --wazuh-server "$name" $(wazuh_flags) "${extra[@]}")
  fi
  kv_put "wazuh/server/$name/installed" "$(date -u +%FT%TZ)"
}

s_enrollment() {
  # Agent phải có mật khẩu mới đăng ký được (mặc định của bộ cài là không cần mật khẩu)
  secret_get common/wazuh_enrollment_password >"$OSSEC/etc/authd.pass"
  chown root:wazuh "$OSSEC/etc/authd.pass"; chmod 640 "$OSSEC/etc/authd.pass"
  sed -i 's|<use_password>no</use_password>|<use_password>yes</use_password>|' "$OSSEC/etc/ossec.conf"
  grep -q '<use_password>yes</use_password>' "$OSSEC/etc/ossec.conf" || die "Không bật được use_password trong ossec.conf"
  svc_start wazuh-manager
}

s_syslog_input() {
  local cidr; cidr="$(plan_opt trusted_cidr)"
  if ! grep -q 'siem-installer: syslog' "$OSSEC/etc/ossec.conf"; then
    cat >>"$OSSEC/etc/ossec.conf" <<XML

<ossec_config>
  <!-- siem-installer: syslog từ Vector, Falcosidekick, thiết bị mạng -->
  <remote>
    <connection>syslog</connection>
    <port>514</port>
    <protocol>tcp</protocol>
    <allowed-ips>$cidr</allowed-ips>
  </remote>
</ossec_config>
XML
  fi
  svc_start wazuh-manager
  wait_port 1514 180
  local name; name="$(role_name wazuh-server)"
  kv_put "wazuh/server/$name/ready" "$(my_ip)"
  publish_fact wazuh_manager "$(my_ip) (agent 1514/tcp, đăng ký 1515/tcp, API 55000)"
}

# Luật và decoder cục bộ cho các nguồn do bộ cài nối vào
s_local_rules() {
  cat >"$OSSEC/etc/decoders/siem_decoders.xml" <<'XML'
<!-- siem-installer: Falco qua Falcosidekick (syslog, nội dung JSON) -->
<decoder name="falco">
  <program_name>^falco|^Falco</program_name>
</decoder>
<decoder name="falco-json">
  <parent>falco</parent>
  <plugin_decoder offset="after_parent">JSON_Decoder</plugin_decoder>
</decoder>
XML
  cat >"$OSSEC/etc/rules/siem_rules.xml" <<'XML'
<group name="siem_installer,">
  <!-- Sự kiện thử đầu-cuối do bộ cài sinh ra (agent, Vector, Kafka) -->
  <rule id="100900" level="10">
    <match>SIEM-E2E-TEST</match>
    <description>SIEM end-to-end test event: $(full_log)</description>
    <group>siem_e2e,</group>
  </rule>
  <!-- Falco: priority Critical/Error -> 12, Warning -> 7, còn lại 5 -->
  <rule id="100910" level="5">
    <decoded_as>falco</decoded_as>
    <description>Falco: $(output)</description>
    <group>falco,kubernetes,</group>
  </rule>
  <rule id="100911" level="7">
    <if_sid>100910</if_sid>
    <field name="priority">Warning|Notice</field>
    <description>Falco warning: $(output)</description>
    <group>falco,kubernetes,</group>
  </rule>
  <rule id="100912" level="12">
    <if_sid>100910</if_sid>
    <field name="priority">Critical|Error|Alert|Emergency</field>
    <description>Falco critical: $(output)</description>
    <group>falco,kubernetes,</group>
  </rule>
  <!-- OpenCanary: mọi tương tác với bẫy đều đáng ngờ -->
  <rule id="100920" level="12">
    <decoded_as>json</decoded_as>
    <field name="node_id">^canary-</field>
    <description>OpenCanary: honeypot $(node_id) touched from $(src_host)</description>
    <group>honeypot,opencanary,</group>
  </rule>
  <!-- Vector archive / syslog: IOC từ MISP khớp IP nguồn -->
  <rule id="100930" level="12">
    <if_group>authentication_failed|web|sshd</if_group>
    <list field="srcip" lookup="address_match_key">etc/lists/misp-ip</list>
    <description>Source IP $(srcip) is a known IOC from MISP</description>
    <group>misp,ioc,</group>
  </rule>
</group>
XML
  mkdir -p "$OSSEC/etc/lists"
  [[ -s "$OSSEC/etc/lists/misp-ip" ]] || echo "203.0.113.255:placeholder" >"$OSSEC/etc/lists/misp-ip"
  if ! grep -q 'etc/lists/misp-ip' "$OSSEC/etc/ossec.conf"; then
    sed -i '0,/<list>etc\/lists\/audit-keys<\/list>/s//<list>etc\/lists\/audit-keys<\/list>\n    <list>etc\/lists\/misp-ip<\/list>/' "$OSSEC/etc/ossec.conf"
  fi
  chown -R wazuh:wazuh "$OSSEC/etc/decoders/siem_decoders.xml" "$OSSEC/etc/rules/siem_rules.xml" "$OSSEC/etc/lists"
  "$OSSEC/bin/wazuh-analysisd" -t
  svc_start wazuh-manager
}

has_role_planned() { [[ "$(planned_count "$1")" != 0 ]]; }

s_integrations() {
  [[ "$(role_ordinal wazuh-server)" == 1 ]] || { echo "Tích hợp cấu hình trên master"; return 0; }
  local changed=0
  # Wazuh -> DFIR-IRIS: cảnh báo mức >= 10 thành alert trong IRIS
  if has_role_planned dfir-iris; then
    local iris key
    iris="$(kv_wait integration/iris_url 21600)"
    key="$(need_secret dfir-iris/api_key)"
    install -m 750 -o root -g wazuh /dev/stdin "$OSSEC/integrations/custom-iris" <<'SH'
#!/bin/sh
WPYTHON_BIN="framework/python/bin/python3"
DIR_NAME="$(cd "$(dirname "$0")/.." && pwd)"
exec "${DIR_NAME}/${WPYTHON_BIN}" "${DIR_NAME}/integrations/custom-iris.py" "$@"
SH
    install -m 750 -o root -g wazuh /dev/stdin "$OSSEC/integrations/custom-iris.py" <<'PY'
# siem-installer: gửi cảnh báo Wazuh sang DFIR-IRIS (POST /alerts/add)
import json, ssl, sys, urllib.request
alert_file, api_key, hook_url = sys.argv[1], sys.argv[2], sys.argv[3]
a = json.load(open(alert_file))
lvl = int(a.get("rule", {}).get("level", 0))
sev = 6 if lvl >= 13 else 5 if lvl >= 11 else 4 if lvl >= 8 else 3
body = {
    "alert_title": f"Wazuh {a['rule'].get('id')}: {a['rule'].get('description', '')[:200]}",
    "alert_description": a.get("full_log", "")[:4000],
    "alert_source": "Wazuh",
    "alert_source_ref": a.get("id", ""),
    "alert_source_link": "",
    "alert_severity_id": sev,
    "alert_status_id": 2,
    "alert_customer_id": 1,
    "alert_source_event_time": a.get("timestamp", ""),
    "alert_source_content": a,
    "alert_tags": "wazuh," + ",".join(a.get("rule", {}).get("groups", [])),
}
ctx = ssl.create_default_context()
ctx.check_hostname = False          # IRIS dùng chứng chỉ tự ký của chính nó
ctx.verify_mode = ssl.CERT_NONE
req = urllib.request.Request(hook_url.rstrip("/") + "/alerts/add", data=json.dumps(body).encode(),
                             headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"})
urllib.request.urlopen(req, context=ctx, timeout=20).read()
PY
    sed -i '/<!-- siem-installer:iris BEGIN -->/,/<!-- siem-installer:iris END -->/d' "$OSSEC/etc/ossec.conf"
    cat >>"$OSSEC/etc/ossec.conf" <<XML
<!-- siem-installer:iris BEGIN -->
<ossec_config>
  <integration>
    <name>custom-iris</name>
    <hook_url>$iris</hook_url>
    <api_key>$key</api_key>
    <level>10</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
<!-- siem-installer:iris END -->
XML
    changed=1
  fi
  # MISP -> Wazuh: đồng bộ IOC (IP) thành CDB list mỗi giờ
  if has_role_planned misp; then
    local misp mkey
    misp="$(kv_wait integration/misp_url 21600)"
    mkey="$(need_secret misp/api_key)"
    (umask 077; printf 'MISP_URL=%s
MISP_KEY=%s
' "$misp" "$mkey" >/etc/siem-misp-sync.env)
    install -m 750 /dev/stdin /usr/local/sbin/siem-misp-sync <<'SH'
#!/usr/bin/env bash
# siem-installer: kéo IP IOC (to_ids) từ MISP thành CDB list cho Wazuh
set -euo pipefail
. /etc/siem-misp-sync.env
out=/var/ossec/etc/lists/misp-ip
curl -fsS -k -H "Authorization: $MISP_KEY" -H 'Accept: application/json' -H 'Content-Type: application/json'   -d '{"returnFormat":"json","type":["ip-dst","ip-src"],"to_ids":1,"last":"90d"}'   "$MISP_URL/attributes/restSearch"   | /usr/bin/python3 -c 'import json,sys
d=json.load(sys.stdin); seen=set()
for a in d.get("response",{}).get("Attribute",[]):
    v=a["value"].split("|")[0]
    if v not in seen: seen.add(v); print("%s:misp-%s" % (v, a.get("event_id","")))' >"$out.new"
[ -s "$out.new" ] && mv "$out.new" "$out" && chown wazuh:wazuh "$out"
/var/ossec/bin/wazuh-control reload >/dev/null 2>&1 || systemctl restart wazuh-manager
SH
    echo '5 * * * * root /usr/local/sbin/siem-misp-sync' >/etc/cron.d/siem-misp-sync
    /usr/local/sbin/siem-misp-sync || warn "Lần đồng bộ MISP đầu chưa được, cron sẽ thử lại"
  fi
  # Shuffle: Wazuh có sẵn integration "shuffle", cần URL webhook của workflow do người vận hành tạo
  if has_role_planned shuffle; then
    integration "Wazuh -> Shuffle (webhook)" wazuh-server shuffle manual \
      "Tạo workflow có Webhook trigger trong Shuffle, rồi thêm <integration><name>shuffle</name><hook_url>URL</hook_url><level>10</level><alert_format>json</alert_format></integration> vào ossec.conf của wazuh-1"
  fi
  ((changed)) && svc_start wazuh-manager
  return 0
}

# ---------------------------------------------------------------- kiểm tra luồng
alerts_has() { grep -q -- "$1" "$OSSEC/logs/alerts/alerts.json" 2>/dev/null; }
indexer_has() { # tìm chuỗi trong wazuh-alerts-* trên indexer
  local ip pw body
  ip="$(peers wazuh-indexer | awk '$1==1{print $3}')"; pw="$(wazuh_pw admin)"
  body="$(python3 -c 'import json,sys;print(json.dumps({"query":{"match_phrase":{"full_log":sys.argv[1]}}}))' "$1")"
  curl -fsS -k -u "admin:$pw" -H 'Content-Type: application/json' \
    "https://$ip:9200/wazuh-alerts-*/_search?size=1" -d "$body" \
    | python3 -c 'import json,sys;d=json.load(sys.stdin);sys.exit(0 if d["hits"]["total"]["value"]>0 else 1)'
}
iris_has() {
  local iris key
  iris="$(kv_get integration/iris_url)"; key="$(need_secret dfir-iris/api_key)"
  curl -fsS -k -H "Authorization: Bearer $key" "$iris/alerts/filter?per_page=50&alert_title=SIEM" | grep -q -- "$1"
}
e2e_flows() {
  local k v src
  # Mọi nguồn đã đăng ký nonce thử: e2e/<loại>/<máy> = nonce
  for k in $(cluster_json | python3 -c 'import json,sys
d=json.load(sys.stdin)
for n in d["nodes"]:
    for r in ("wazuh-agent","log-shipper","log-pipeline","sensor","k8s"):
        if r in n["roles"]: print(r + "/" + n["hostname"])'); do
    v="$(kv_get "e2e/$k" 2>/dev/null)" || continue
    src="${k%%/*}"
    hc_int "$src ${k#*/} -> Wazuh manager (cảnh báo)" "$src" wazuh-server alerts_has "$v"
    hc_int "$src ${k#*/} -> Wazuh indexer (Filebeat)" wazuh-server wazuh-indexer indexer_has "$v"
    if has_role_planned dfir-iris; then
      hc_int "$src ${k#*/} -> DFIR-IRIS (alert)" wazuh-server dfir-iris iris_has "$v"
    fi
  done
  if has_role_planned misp; then
    hc_int "MISP -> Wazuh CDB list (IOC)" misp wazuh-server grep -q '^198.51.100.77:' "$OSSEC/etc/lists/misp-ip"
  fi
  if has_role_planned opencanary; then
    local ip n; n="$(e2e_nonce)"
    for ip in $(peers opencanary | awk '{print $3}'); do
      # Đăng nhập thử FTP vào bẫy với tên chứa nonce, rồi chờ cảnh báo
      curl -s --max-time 5 "ftp://$ip/" --user "$n:x" >/dev/null 2>&1 || true
    done
    sleep 20
    hc_int "OpenCanary -> Wazuh (cảnh báo bẫy)" opencanary wazuh-server alerts_has "$n"
  fi
}

api_token() {
  curl -fsS -k -u "wazuh-wui:$(wazuh_pw wazuh-wui)" -X POST \
    "https://127.0.0.1:55000/security/user/authenticate?raw=true"
}

role_health() {
  local n; n="$(planned_count wazuh-server)"
  hc_svc wazuh-manager
  hc_svc filebeat
  hc_port 1514; hc_port 1515; hc_port 55000; hc_port 514
  hc "API Wazuh đăng nhập được (user wazuh-wui)" api_token
  hc "Filebeat gửi được tới indexer" filebeat test output
  hc "bật mật khẩu đăng ký agent" grep -q '<use_password>yes</use_password>' "$OSSEC/etc/ossec.conf"
  if [[ "$(role_ordinal wazuh-server)" == 1 ]]; then e2e_flows; fi
  if ((n > 1)); then
    hc "cụm manager đủ $n node" bash -c "
      t=\$(curl -fsS -k -u 'wazuh-wui:$(wazuh_pw wazuh-wui)' -X POST 'https://127.0.0.1:55000/security/user/authenticate?raw=true') || exit 1
      c=\$(curl -fsS -k -H \"Authorization: Bearer \$t\" https://127.0.0.1:55000/cluster/nodes) || exit 1
      python3 -c 'import json,sys; sys.exit(0 if json.loads(sys.argv[1])[\"data\"][\"total_affected_items\"]==$n else 1)' \"\$c\""
  fi
}
