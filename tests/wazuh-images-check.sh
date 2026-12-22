#!/usr/bin/env bash
# Checks the Wazuh-side configuration that Build Open SIEM generates, against the official Wazuh images from
# Docker Hub (no packages.wazuh.com needed):
#   1. cloud-logs: the ossec.conf block for all 17 cloud sources is accepted by wazuh-modulesd -t and
#      wazuh-analysisd -t, and a wrong option is refused (proves the check really parses the modules).
#   2. enrollment: a manager set up like the wazuh-server role (password + certificate from a cluster CA)
#      enrolls an agent that has the right CA, and refuses a wrong CA or a missing password.
#   3. wazuh-indexer: the siem-replicas template, the siem-retention ISM policy (policy attached to a new
#      wazuh-alerts-* index, and a 1-minute copy of the policy really deletes an index), and the siem-daily
#      snapshot management policy plus one snapshot (fs repository standing in for S3).
# Only dummy values are used. Requires Docker. Usage: tests/wazuh-images-check.sh [wazuh-version]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER="${1:-4.14.12}"
WORK="$(mktemp -d /tmp/bos-wazuh.XXXXXX)"
MGR=bos-wazuh-mgr-$$; IDX=bos-wazuh-idx-$$; ENR=bos-wazuh-enr-$$; AG=bos-wazuh-ag-$$
cleanup() { docker rm -f "$MGR" "$IDX" "$ENR" "$AG" >/dev/null 2>&1 || true; rm -rf "$WORK"; }
trap cleanup EXIT
pass() { printf '  PASS  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; exit 1; }

echo "== cloud-logs configuration against wazuh/wazuh-manager:$VER"
ALL=aws-cloudtrail,aws-vpcflow,aws-guardduty,aws-config,aws-waf,aws-alb,aws-s3-access,aws-cloudwatch,aws-inspector
ALL=$ALL,azure-log-analytics,azure-graph,azure-storage,gcp-pubsub,gcp-bucket,office365,ms-graph,github
python3 "$ROOT/node/lib/cloud-sources.py" template --enable "$ALL" >"$WORK/cloud.ini"
python3 - "$WORK/cloud.ini" <<'PY'
import configparser, sys
c = configparser.ConfigParser(); c.read(sys.argv[1])
dummy = {"bucket": "example-bucket", "aws_access_key_id": "AKIAEXAMPLE", "aws_secret_access_key": "example",
         "regions": "us-east-1", "log_groups": "/aws/example", "tenant_domain": "example.onmicrosoft.com",
         "application_id": "00000000-0000-0000-0000-000000000001", "application_key": "example",
         "workspace_id": "00000000-0000-0000-0000-000000000002", "account_name": "example",
         "account_key": "example", "project_id": "example", "subscription": "example",
         "credentials_file": "/tmp/gcp.json", "tenant_id": "00000000-0000-0000-0000-000000000003",
         "client_id": "00000000-0000-0000-0000-000000000004", "client_secret": "example",
         "org_name": "example-org", "api_token": "example", "token": "example"}
for s in c.sections():
    for k, v in c[s].items():
        if not v and k in dummy:
            c[s][k] = dummy[k]
c.write(open(sys.argv[1], "w"))
PY
docker run -d --name "$MGR" -v "$ROOT/node/lib/cloud-sources.py:/t/cs.py:ro" -v "$WORK/cloud.ini:/t/cloud.ini:ro" \
  --entrypoint sleep "wazuh/wazuh-manager:$VER" infinity >/dev/null
docker exec "$MGR" bash -c '
  set -e
  cp -a /var/ossec/data_tmp/exclusion/var/ossec/etc/. /var/ossec/etc/ 2>/dev/null || true  # files the image restores at boot
  echo "{}" >/tmp/gcp.json
  python3 /t/cs.py build /t/cloud.ini /var/ossec /tmp/cloud.xml
  cat /tmp/cloud.xml >>/var/ossec/etc/ossec.conf' || fail "cloud-sources.py build"
docker exec "$MGR" bash -c 'cd /var/ossec && bin/wazuh-modulesd -t && bin/wazuh-analysisd -t' >/dev/null 2>&1 \
  && pass "17 cloud sources accepted by wazuh-modulesd -t and wazuh-analysisd -t" || fail "Wazuh refused the cloud block"
docker exec "$MGR" bash -c 'cd /var/ossec && sed -i "0,/<office365>/s//<office365><bogus_option>1<\/bogus_option>/" etc/ossec.conf && ! bin/wazuh-modulesd -t' \
  >/dev/null 2>&1 && pass "a wrong module option is refused (the check is real)" || fail "negative check"
docker exec "$MGR" bash -c 'stat -c "%a %U:%G" /var/ossec/wodles/credentials/office365.secret' | grep '^640 root:wazuh$' >/dev/null \
  && pass "credential files are 0640 root:wazuh" || fail "credential file permissions"

echo "== agent enrollment against wazuh/wazuh-manager:$VER and wazuh/wazuh-agent:$VER"
( cd "$WORK"
  openssl ecparam -name secp384r1 -genkey -noout -out ca.key
  openssl req -x509 -new -key ca.key -subj "/CN=Test cluster CA" -days 2 -out ca.crt
  openssl ecparam -name secp384r1 -genkey -noout -out other.key
  openssl req -x509 -new -key other.key -subj "/CN=Other CA" -days 2 -out other-ca.crt ) 2>/dev/null
docker run -d --name "$ENR" -e INDEXER_URL=https://127.0.0.1:9200 -e FILEBEAT_SSL_VERIFICATION_MODE=none "wazuh/wazuh-manager:$VER" >/dev/null
sleep 5; EIP="$(docker inspect "$ENR" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
( cd "$WORK"
  openssl ecparam -name prime256v1 -genkey -noout -out node.key
  openssl req -new -key node.key -subj "/CN=wazuh-1" -out node.csr
  printf 'subjectAltName=DNS:wazuh-1,IP:%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$EIP" >ext.cnf
  openssl x509 -req -in node.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out node.crt
  cat node.crt ca.crt >node-chain.crt
  python3 -c 'import secrets;print(secrets.token_urlsafe(18))' >authd.pass; chmod 644 ./* ) 2>/dev/null
for _i in $(seq 1 30); do grep 'wazuh-authd is running' >/dev/null <<<"$(docker exec "$ENR" /var/ossec/bin/wazuh-control status 2>/dev/null || true)" && break; sleep 5; done
for f in node-chain.crt node.key authd.pass; do docker cp "$WORK/$f" "$ENR:/tmp/$f"; done
docker exec "$ENR" bash -c 'O=/var/ossec
  install -m 640 -o root -g wazuh /tmp/authd.pass $O/etc/authd.pass
  sed -i "s|<use_password>no</use_password>|<use_password>yes</use_password>|" $O/etc/ossec.conf
  install -m 640 -o root -g wazuh /tmp/node-chain.crt $O/etc/sslmanager.cert
  install -m 640 -o root -g wazuh /tmp/node.key $O/etc/sslmanager.key
  $O/bin/wazuh-control restart >/dev/null 2>&1; sleep 8'
enroll() { # enroll CAFILE USE_PASSWORD
  docker rm -f "$AG" >/dev/null 2>&1 || true
  docker run -d --name "$AG" -v "$WORK/$1:/ca.pem:ro" --entrypoint sleep "wazuh/wazuh-agent:$VER" infinity >/dev/null
  local pw=(); [[ "$2" == yes ]] && pw=(-P "$(cat "$WORK/authd.pass")")
  docker exec "$AG" /var/ossec/bin/agent-auth -m "$EIP" -A "bos-test-$RANDOM" "${pw[@]}" -v /ca.pem >/dev/null 2>&1
}
enroll ca.crt yes && pass "agent with the cluster CA and the password enrolls" || fail "enrollment with the right CA"
enroll other-ca.crt yes && fail "a wrong CA was accepted" || pass "agent with a wrong CA refuses the manager"
enroll ca.crt no && fail "enrollment without password was accepted" || pass "enrollment without the password is refused"

echo "== indexer policies against wazuh/wazuh-indexer:$VER"
cat >"$WORK/opensearch.yml" <<'YML'
network.host: 0.0.0.0
cluster.name: bos-test
node.name: n1
discovery.type: single-node
path.data: /var/lib/wazuh-indexer
path.logs: /var/log/wazuh-indexer
path.repo: ["/tmp/snaps"]
plugins.security.disabled: true
YML
docker run -d --name "$IDX" -u 1000 -e OPENSEARCH_PATH_CONF=/usr/share/wazuh-indexer/config \
  -e OPENSEARCH_JAVA_OPTS="-Xms1g -Xmx1g" -v "$WORK/opensearch.yml:/usr/share/wazuh-indexer/config/opensearch.yml:ro" \
  --tmpfs /var/lib/wazuh-indexer:uid=1000 --tmpfs /var/log/wazuh-indexer:uid=1000 --tmpfs /tmp/snaps:uid=1000 \
  --entrypoint /usr/share/wazuh-indexer/bin/opensearch "wazuh/wazuh-indexer:$VER" >/dev/null
IP=""; for _i in $(seq 1 60); do
  sleep 5; IP="$(docker inspect "$IDX" --format '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}')"
  curl -fs --noproxy '*' "http://$IP:9200" >/dev/null 2>&1 && break
done
curl -fs --noproxy '*' "http://$IP:9200" >/dev/null || fail "indexer did not start"
idx_api() {
  if [[ -n "${3:-}" ]]; then curl -fsS --noproxy '*' -X "$1" -H 'content-type: application/json' "http://$IP:9200$2" -d "$3"
  else curl -fsS --noproxy '*' -X "$1" "http://$IP:9200$2"; fi
}
role_ordinal() { echo 1; }; plan_opt() { echo ""; }; planned_count() { echo 3; }; note() { :; }
eval "$(sed -n '/^s_policies()/,/^}/p' "$ROOT/node/roles/wazuh-indexer.sh")"
s_policies && s_policies && pass "template and ISM policy created, second run is a no-op"
idx_api PUT /wazuh-alerts-4.x-2026.01.01 >/dev/null; sleep 2
idx_api GET /wazuh-alerts-4.x-2026.01.01/_settings | grep '"number_of_replicas":"1"' >/dev/null && pass "new alert index gets 1 replica" || fail "replicas"
planned_count() { echo 9; }; s_policies >/dev/null; idx_api PUT /wazuh-alerts-4.x-2026.01.02 >/dev/null; sleep 2
idx_api GET /wazuh-alerts-4.x-2026.01.02/_settings | grep '"number_of_shards":"5"' >/dev/null && pass "9 indexers: alert index gets 5 primary shards" || fail "shards"
idx_api GET /_plugins/_ism/explain/wazuh-alerts-4.x-2026.01.01 | grep '"policy_id":"siem-retention"' >/dev/null \
  && pass "new alert index is managed by siem-retention" || fail "ISM template"
# Same policy shape with 1 minute instead of the configured days, to see the delete action run
idx_api PUT /_cluster/settings '{"persistent":{"plugins.index_state_management.job_interval":1}}' >/dev/null
idx_api GET /_plugins/_ism/policies/siem-retention | python3 -c 'import json,sys
p=json.load(sys.stdin)["policy"]
for k in ("policy_id","last_updated_time","schema_version","error_notification"): p.pop(k, None)
p["states"][0]["transitions"][0]["conditions"]["min_index_age"]="1m"
p["ism_template"]=[{"index_patterns":["bos-del-*"],"priority":200}]
print(json.dumps({"policy":p}))' >"$WORK/short.json"
idx_api PUT /_plugins/_ism/policies/bos-short "$(cat "$WORK/short.json")" >/dev/null
idx_api PUT /bos-del-1 >/dev/null
for _i in $(seq 1 60); do sleep 10; idx_api GET /bos-del-1 >/dev/null 2>&1 || break; done
idx_api GET /bos-del-1 >/dev/null 2>&1 && fail "ISM did not delete the index" || pass "ISM delete action removed an expired index"
idx_api PUT /_snapshot/siem-s3 '{"type":"fs","settings":{"location":"/tmp/snaps"}}' >/dev/null
body="$(grep -o '"{\\"description\\":\\"siem-installer daily snapshots.*}"' "$ROOT/node/roles/wazuh-indexer.sh" | sed 's/^"//; s/"$//; s/\\"/"/g; s/\${days}/30/')"
idx_api POST /_plugins/_sm/policies/siem-daily "$body" >/dev/null && pass "snapshot management policy siem-daily accepted" || fail "SM policy"
idx_api PUT "/_snapshot/siem-s3/manual-1?wait_for_completion=true" '{"indices":"wazuh-*"}' | grep '"state":"SUCCESS"' >/dev/null \
  && pass "snapshot of wazuh-* succeeded" || fail "snapshot"
echo "All Wazuh image checks passed."
