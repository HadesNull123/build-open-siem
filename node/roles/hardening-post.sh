#!/usr/bin/env bash
# Hardening sau khi cài: siết quyền file cấu hình, chứng chỉ, secret của từng thành phần (mỗi dịch vụ chạy bằng
# user hệ thống riêng, file chỉ đọc được bởi user đó), kiểm tra file ghi được bởi mọi người, đo lại điểm Lynis.
# shellcheck disable=SC2034
STEPS=(permissions world_writable lynis_after)
HB="$SIEM_STATE/hardening"

perm() { # perm MODE OWNER PATH... (bỏ qua đường dẫn không tồn tại)
  local mode="$1" owner="$2" p; shift 2
  for p in "$@"; do
    [[ -e "$p" ]] || continue
    chown "$owner" "$p"; chmod "$mode" "$p"
    echo "$mode $owner $p"
  done
}

s_permissions() {
  perm 700 root:root "$SIEM_ETC" "$SIEM_STATE" "$SIEM_TLS"
  perm 600 root:root "$SIEM_ETC/node.json" "$SIEM_ETC/inventory.json" "$SIEM_TLS/node.key"
  perm 750 root:kafka /etc/kafka; perm 700 kafka:kafka /etc/kafka/ssl /var/lib/kafka
  perm 600 kafka:kafka /etc/kafka/server.properties /etc/kafka/client-ssl.properties
  perm 750 root:openbao /etc/openbao; perm 640 root:openbao /etc/openbao/openbao.hcl
  perm 700 openbao:openbao /opt/openbao/data
  perm 750 root:vector /etc/vector; perm 640 root:vector /etc/vector/vector.yaml
  perm 600 root:root /etc/default/vector /etc/default/vector.s3 /etc/siem-prowler.env /etc/warpgate.yaml
  perm 700 root:root /etc/velociraptor; perm 600 root:root /etc/velociraptor/server.config.yaml
  perm 750 root:wazuh /var/ossec/etc; perm 640 root:wazuh /var/ossec/etc/authd.pass /var/ossec/etc/ossec.conf
  perm 700 root:root "$SIEM_HOME/wazuh"; perm 600 root:root "$SIEM_HOME/wazuh/wazuh-install-files.tar"
  local d
  for d in /opt/siem/*; do
    [[ -d "$d" ]] || continue
    perm 750 root:root "$d"
    perm 600 root:root "$d/.env"
  done
  report ok "Đã siết quyền file cấu hình, chứng chỉ, secret theo nguyên tắc quyền tối thiểu"
}

s_world_writable() {
  local ww
  ww="$(find /etc /opt /usr/local -xdev -type f -perm -0002 2>/dev/null | head -50)"
  if [[ -n "$ww" ]]; then
    echo "$ww" | xargs -r chmod o-w
    report warn "Bỏ quyền ghi của mọi người (o-w) trên: $(echo "$ww" | tr '\n' ' ')"
  fi
}

s_lynis_after() {
  local before after
  before="$(cat "$HB/lynis-before" 2>/dev/null || echo '?')"
  after="$(lynis audit system --quick --no-colors 2>/dev/null | awk -F'[: ]+' '/Hardening index/{print $4; exit}')"
  echo "${after:-?}" >"$HB/lynis-after"
  note "Điểm Lynis: trước ${before}, sau ${after:-?} (thang 100)"
  kv_put "hardening/$(hostname -s)/lynis_after" "${after:-?}"
  publish_fact hardening "CIS L$(json_get "$SIEM_ETC/node.json" "d.get('hardening',{}).get('level',1)"), Lynis ${before} -> ${after:-?}, chi tiết $HB/controls.tsv"
  # Gửi bảng mục CIS đã áp dụng/bỏ qua về máy chủ chung
  if [[ -f "$HB/controls.tsv" ]]; then
    report info "Bảng mục CIS:"$'\n'"$(cat "$HB/controls.tsv")"
  fi
}

role_health() {
  hc "thư mục cấu hình bộ cài chỉ root đọc được" bash -c "[ \"\$(stat -c %a '$SIEM_ETC')\" = 700 ]"
  hc "không còn file ghi được bởi mọi người trong /etc, /opt" \
    bash -c '[ -z "$(find /etc /opt -xdev -type f -perm -0002 2>/dev/null | head -1)" ]'
  hc "đã đo điểm Lynis sau hardening" test -s "$HB/lynis-after"
}
