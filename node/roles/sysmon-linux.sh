#!/usr/bin/env bash
# Sysmon for Linux (MIT): ghi sự kiện tạo tiến trình, kết nối mạng, ghi file vào syslog cho Wazuh.
# Gói Sysmon yêu cầu chấp nhận EULA: người vận hành phải đặt SIEM_ACCEPT_SYSMON_EULA=yes khi chạy install.sh.
# shellcheck disable=SC2034
STEPS=(eula repo install config)
s_eula() {
  [[ "${SIEM_ACCEPT_SYSMON_EULA:-}" == yes ]] || \
    die "Sysmon cần chấp nhận EULA của Microsoft. Đọc https://github.com/microsoft/SysmonForLinux rồi chạy lại với SIEM_ACCEPT_SYSMON_EULA=yes"
}
s_repo() {
  local v; v="$(. /etc/os-release && echo "$VERSION_ID")"
  download "https://packages.microsoft.com/config/ubuntu/${v}/packages-microsoft-prod.deb" /tmp/ms-prod.deb
  apt_install /tmp/ms-prod.deb
  apt_update
}
s_install() { apt_install sysmonforlinux; }
s_config() {
  mkdir -p /etc/sysmon
  cat >/etc/sysmon/siem-config.xml <<'XML'
<Sysmon schemaversion="4.81">
  <EventFiltering>
    <RuleGroup name="siem" groupRelation="or">
      <ProcessCreate onmatch="exclude"/>
      <NetworkConnect onmatch="exclude">
        <DestinationIp condition="is">127.0.0.1</DestinationIp>
      </NetworkConnect>
      <FileCreate onmatch="include">
        <TargetFilename condition="begin with">/etc/</TargetFilename>
        <TargetFilename condition="begin with">/tmp/</TargetFilename>
      </FileCreate>
    </RuleGroup>
  </EventFiltering>
</Sysmon>
XML
  sysmon -accepteula -i /etc/sysmon/siem-config.xml || sysmon -c /etc/sysmon/siem-config.xml
}
role_health() {
  hc_svc sysmon
  hc "Sysmon đang ghi sự kiện" bash -c 'journalctl -u sysmon --since "-30min" -q 2>/dev/null | grep -q . || grep -q sysmon /var/log/syslog'
}
