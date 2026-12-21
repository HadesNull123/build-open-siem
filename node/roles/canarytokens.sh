#!/usr/bin/env bash
# Self-hosted Canarytokens (thinkst/canarytokens-docker, BSD): decoys (links, files, DNS) that alert when opened.
# Needs a domain delegated to this machine for DNS (set SIEM_CANARY_DOMAIN when running install.sh).
# shellcheck disable=SC2034
STEPS=(docker fetch env start)
D=/opt/siem/canarytokens
s_docker() { install_docker; }
s_fetch() { [[ -d "$D/.git" ]] || git clone -q "$CANARYTOKENS_REPO" "$D"; }
s_env() {
  local dom="${SIEM_CANARY_DOMAIN:-canary.$(json_get "$SIEM_ETC/node.json" "d['cluster_name']").local}"
  [[ -f "$D/switchboard.env" ]] || cp "$D/switchboard.env.dist" "$D/switchboard.env"
  [[ -f "$D/frontend.env" ]] || cp "$D/frontend.env.dist" "$D/frontend.env"
  env_set "$D/frontend.env" CANARY_DOMAINS "$dom"
  env_set "$D/frontend.env" CANARY_NXDOMAINS "nx.$dom"
  env_set "$D/switchboard.env" CANARY_PUBLIC_IP "$(my_ip)"
  env_set "$D/switchboard.env" CANARY_PUBLIC_DOMAIN "$dom"
  env_set "$D/switchboard.env" CANARY_ALERT_EMAIL_FROM_ADDRESS "canary@$dom"
  chmod 600 "$D"/*.env
  publish_fact canarytokens "http://$(my_ip)/generate (domain $dom must have its NS pointing to this machine)"
}
s_start() { (cd "$D" && docker compose pull -q && docker compose up -d); wait_http http://127.0.0.1/generate 600 || die "Canarytokens did not answer"; }
role_health() {
  hc "every Canarytokens container is running" compose_running "$D"
  hc_http "token generation page answers" http://127.0.0.1/generate
  integration "Canarytokens -> Wazuh/IRIS (webhook)" canarytokens wazuh-server manual \
    "Set a webhook to Shuffle or the on-call email on every token you create"
}
