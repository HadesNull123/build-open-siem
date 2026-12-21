#!/usr/bin/env bash
# Wazuh dashboard (giao diện web, cổng 443).
# shellcheck disable=SC2034,SC2046
# shellcheck source=../lib/wazuh.sh
source "$SIEM_HOME/bundle/lib/wazuh.sh"
STEPS=(prepare wait_server install)

s_prepare() { wazuh_prepare; }
s_wait_server() {
  note "Chờ Wazuh manager master sẵn sàng"
  kv_wait wazuh/server/wazuh-1/ready 14400
}
s_install() {
  local name; name="$(role_name wazuh-dashboard)"
  if pkg_installed wazuh-dashboard && svc_active wazuh-dashboard; then
    echo "wazuh-dashboard đã cài"
  else
    local extra=()
    pkg_installed wazuh-dashboard && extra+=(-o)
    (cd "$W_DIR" && bash wazuh-install.sh --wazuh-dashboard "$name" $(wazuh_flags) "${extra[@]}")
  fi
  publish_fact wazuh_dashboard_url "https://$(my_ip)/ (user admin, mật khẩu trong secrets/wazuh/wazuh-install-files.tar)"
}

role_health() {
  hc_svc wazuh-dashboard
  hc_port 443
  # Dashboard dùng chứng chỉ do bộ cài Wazuh cấp theo IP; kiểm tra cục bộ nên bỏ qua tên máy
  hc_http "trang đăng nhập dashboard trả lời" "https://127.0.0.1/app/login" -k
  hc "dashboard kết nối được indexer (api/status)" bash -c \
    "curl -fsS -k -u 'admin:$(wazuh_pw admin)' https://127.0.0.1/api/status | grep -q '\"state\":\"green\"'"
}
