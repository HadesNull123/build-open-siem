#!/usr/bin/env bash
# Velociraptor server: frontend cho client 8000, giao diện 8889. Gói .deb được sinh từ chính binary.
# Cấu hình client (để cài lên máy cần điều tra) được lưu vào gói bàn giao.
# shellcheck disable=SC2034
STEPS=(download config package admin client_config)
CFG=/etc/velociraptor/server.config.yaml

s_download() {
  if [[ ! -x /usr/local/bin/velociraptor ]]; then
    url_exists "$VELOCIRAPTOR_URL" || die "Không thấy $VELOCIRAPTOR_URL, sửa VELOCIRAPTOR_* trong versions.env"
    download "$VELOCIRAPTOR_URL" /usr/local/bin/velociraptor
    chmod 755 /usr/local/bin/velociraptor
  fi
  velociraptor version
}

s_config() {
  [[ -s "$CFG" ]] && { echo "Đã có cấu hình"; return 0; }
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
  if pkg_installed velociraptor-server; then echo "Đã cài gói"; return 0; fi
  (cd /tmp && velociraptor --config "$CFG" debian server --binary /usr/local/bin/velociraptor --output /tmp/velociraptor-server.deb)
  apt_install /tmp/velociraptor-server.deb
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
  # Bản cho mọi node trong cụm tự cài client (vai trò velociraptor-client)
  secret_put common/velociraptor_client.yaml /tmp/client.config.yaml
  rm -f /tmp/client.config.yaml
}

clients_enrolled() { # clients_enrolled N
  local c
  c="$(velociraptor --config "$CFG" query "SELECT count() AS c FROM clients() GROUP BY 1" --format json 2>/dev/null \
       | python3 -c 'import json,sys;d=json.load(sys.stdin);print(d[0]["c"] if d else 0)')" || return 1
  echo "đã đăng ký $c/$1 client"
  ((c >= $1))
}

role_health() {
  local want
  want="$(cluster_json | python3 -c 'import json,sys;print(sum(1 for n in json.load(sys.stdin)["nodes"] if "velociraptor-client" in n["roles"]))')"
  if ((want > 0)); then
    hc_int "Velociraptor client mọi node -> server" velociraptor-client velociraptor clients_enrolled "$want"
  fi
  hc_svc velociraptor_server
  hc_port 8000
  hc_port 8889
  hc "giao diện Velociraptor trả lời" bash -c "curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8889/app/index.html | grep -qE '^(200|401|302)$'"
}
