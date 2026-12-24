#!/usr/bin/env bash
# Velociraptor server: client frontend on 8000, GUI on 8889. The .deb packages are built from the binary itself.
# The client configuration (to install on machines under investigation) goes into the handover package.
# shellcheck disable=SC2034
STEPS=(download config package admin client_config)
CFG=/etc/velociraptor/server.config.yaml

s_download() {
  if [[ ! -x /usr/local/bin/velociraptor ]]; then
    install_binary "$VELOCIRAPTOR_URL" /usr/local/bin/velociraptor
  fi
  velociraptor version
}

s_config() {
  [[ -s "$CFG" ]] && { echo "Configuration already exists"; return 0; }
  local ip merge; ip="$(my_ip)"
  merge="$(python3 -c 'import json,sys;ip=sys.argv[1];print(json.dumps({
 "Client":{"server_urls":[f"https://{ip}:8000/"],"use_self_signed_ssl":True},
 "API":{"bind_address":"127.0.0.1"},
 "GUI":{"bind_address":"0.0.0.0","public_url":f"https://{ip}:8889/app/index.html"},
 "Frontend":{"hostname":ip,"bind_address":"0.0.0.0"}}))' "$ip")"
  mkdir -p /etc/velociraptor
  (umask 077; velociraptor config generate --merge "$merge" >"$CFG")
}

s_package() {
  if pkg_installed velociraptor-server; then echo "Package already installed"; return 0; fi
  # --output is a directory since 0.77 (the package is named velociraptor-server-<version>.amd64.deb inside it)
  local out=/tmp/velociraptor-deb deb
  rm -rf "$out"; mkdir -p "$out"
  (cd /tmp && velociraptor --config "$CFG" debian server --binary /usr/local/bin/velociraptor --output "$out/")
  deb="$(find "$out" -maxdepth 1 -name 'velociraptor[-_]server*.deb' | head -1)"
  [[ -n "$deb" ]] || die "Velociraptor did not build its server package in $out"
  apt_install "$deb"
  svc_start velociraptor_server
  wait_port 8889 120
}

s_admin() {
  local pw; pw="$(need_secret velociraptor/admin_password 24)"
  runuser -u velociraptor -- velociraptor --config "$CFG" user add admin "$pw" --role administrator \
    || velociraptor --config "$CFG" user add admin "$pw" --role administrator
  publish_fact velociraptor_url "https://$(my_ip):8889/ (user admin, secrets/velociraptor/admin_password)"
}

s_client_config() {
  velociraptor --config "$CFG" config client >/tmp/client.config.yaml
  secret_put velociraptor/client.config.yaml /tmp/client.config.yaml
  # Copy for every node in the cluster to install the client (role velociraptor-client)
  secret_put common/velociraptor_client.yaml /tmp/client.config.yaml
  rm -f /tmp/client.config.yaml
}

clients_enrolled() { # clients_enrolled N
  local c
  c="$(velociraptor --config "$CFG" query "SELECT count() AS c FROM clients() GROUP BY 1" --format json 2>/dev/null \
       | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d[0]["c"] if d else 0)')" || return 1
  echo "$c/$1 clients enrolled"
  ((c >= $1))
}

role_health() {
  local want
  want="$(cluster_json | python3 -c 'import json,sys;print(sum(1 for n in json.load(sys.stdin)["nodes"] if "velociraptor-client" in n["roles"]))')"
  if ((want > 0)); then
    hc_int "Velociraptor client on every node -> server" velociraptor-client velociraptor clients_enrolled "$want"
  fi
  hc_svc velociraptor_server
  hc_port 8000
  hc_port 8889
  hc "Velociraptor GUI answers" bash -c "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8889/app/index.html | grep -qE '^(200|401|302)$'"
}
