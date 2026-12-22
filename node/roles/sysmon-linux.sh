#!/usr/bin/env bash
# Sysmon for Linux (MIT): logs process creation, network connections and file writes to syslog for Wazuh.
# The Sysmon package requires accepting its EULA: the operator must set SIEM_ACCEPT_SYSMON_EULA=yes when running install.sh.
# shellcheck disable=SC2034
STEPS=(eula repo install config)
s_eula() {
  [[ "${SIEM_ACCEPT_SYSMON_EULA:-}" == yes ]] || \
    die "Sysmon requires accepting the Microsoft EULA. Read https://github.com/microsoft/SysmonForLinux, then run again with SIEM_ACCEPT_SYSMON_EULA=yes"
}
s_repo() {
  local id v; id="$(. /etc/os-release && echo "$ID")"; v="$(. /etc/os-release && echo "$VERSION_ID")"
  download "https://packages.microsoft.com/config/${id}/${v}/packages-microsoft-prod.deb" /tmp/ms-prod.deb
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
  hc "Sysmon is logging events" bash -c 'journalctl -u sysmon --since "-30min" -q 2>/dev/null | grep -q . || grep -q sysmon /var/log/syslog'
}
