#!/usr/bin/env bash
# Velociraptor client: pre-installed and idle on every node so investigation can start right away during an incident
# (no install on an already compromised machine). The client configuration comes from the bootstrap server at install time.
# shellcheck disable=SC2034
STEPS=(wait_server binary package)
s_wait_server() {
  secret_wait common/velociraptor_client.yaml /tmp/velo-client.yaml 21600
  install -d -m 700 /etc/velociraptor
  install -m 600 /tmp/velo-client.yaml /etc/velociraptor/client.config.yaml
  rm -f /tmp/velo-client.yaml
}
s_binary() {
  if [[ ! -x /usr/local/bin/velociraptor ]]; then
    install_binary "$VELOCIRAPTOR_URL" /usr/local/bin/velociraptor
  fi
}
s_package() {
  if pkg_installed velociraptor-client; then echo "Already installed"; return 0; fi
  # --output is a directory since 0.77
  local out=/tmp/velociraptor-deb deb
  rm -rf "$out"; mkdir -p "$out"
  (cd /tmp && velociraptor --config /etc/velociraptor/client.config.yaml debian client --output "$out/")
  deb="$(find "$out" -maxdepth 1 -name 'velociraptor[-_]client*.deb' | head -1)"
  [[ -n "$deb" ]] || die "Velociraptor did not build its client package in $out"
  apt_install "$deb"
  svc_start velociraptor_client
}
role_health() {
  hc_svc velociraptor_client
}
