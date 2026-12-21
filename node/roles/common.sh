#!/usr/bin/env bash
# Vai trò "common": chạy trên mọi máy trước các vai trò khác.
# shellcheck disable=SC2034
STEPS=(packages chrony node_exporter)

s_packages() {
  apt_update
  apt_install curl ca-certificates gnupg python3 python3-venv iproute2 tar openssl git psmisc chrony prometheus-node-exporter
}

s_chrony() {
  local servers
  servers="$(json_get "$SIEM_ETC/node.json" "' '.join(d['options'].get('ntp_servers') or [])")"
  if [[ -n "$servers" ]]; then
    mkdir -p /etc/chrony/sources.d
    : >/etc/chrony/sources.d/siem.sources
    for s in $servers; do echo "server $s iburst" >>/etc/chrony/sources.d/siem.sources; done
    # Chỉ dùng NTP nội bộ: tắt các dòng pool mặc định
    sed -i 's/^\(pool .*\)$/# siem-installer: \1/' /etc/chrony/chrony.conf
    grep -q '^sourcedir /etc/chrony/sources.d' /etc/chrony/chrony.conf \
      || echo 'sourcedir /etc/chrony/sources.d' >>/etc/chrony/chrony.conf
  fi
  if ! has_systemd; then
    # Container thử nghiệm: không được chỉnh giờ hệ thống, chạy chronyd ở chế độ chỉ đo (-x) và không tách nền
    echo 'DAEMON_OPTS="-F 1 -x -n"' >/etc/default/chrony
  fi
  svc_start chrony
}

s_node_exporter() {
  # Để Prometheus (vai trò monitoring) thu số liệu CPU, RAM, đĩa của mọi máy
  svc_start prometheus-node-exporter
  wait_port 9100 60
}

role_health() {
  hc_svc chrony
  hc_svc prometheus-node-exporter
  local tracking synced offset
  tracking="$(chronyc tracking 2>&1 || true)"
  synced=0
  grep -q 'Leap status *: Normal' <<<"$tracking" && synced=1
  offset="$(awk '/^System time/{print $4}' <<<"$tracking")"
  if ((synced)) && awk -v o="${offset:-9}" 'BEGIN{exit !(o<1)}'; then
    hc "đồng bộ giờ, lệch < 1 giây (lệch ${offset}s)" true
  elif [[ "$(plan_opt test_mode)" == True ]]; then
    hc "đồng bộ giờ (test_mode: máy thử không tới được NTP, chỉ kiểm tra chronyd chạy)" svc_active chrony
  else
    hc "đồng bộ giờ, lệch < 1 giây" bash -c "echo 'chưa đồng bộ: $(grep -E "Leap|System time" <<<"$tracking" | tr '\n' ' ')'; false"
  fi
}
