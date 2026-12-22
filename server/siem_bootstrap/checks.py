"""Connection checks for components the operator already runs (brownfield), and the settings to apply on
their side. Checks run from the bootstrap server with short timeouts; results never contain secrets."""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Optional

TIMEOUT = 8


def _ctx(ca_pem: str = "") -> tuple[ssl.SSLContext, bool]:
    """TLS context: verified against the given CA, else the system store. Returns (ctx, verified)."""
    ctx = ssl.create_default_context()
    if ca_pem.strip():
        ctx.load_verify_locations(cadata=ca_pem)
        ctx.check_hostname = False   # internal services are often reached by IP; the CA still pins them
        # private CAs made by hand often lack the key usage extension; Kafka, Vector and Wazuh accept them,
        # so the check does too (the chain is still verified against the given CA)
        ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    return ctx, True


def _http(method: str, url: str, headers: Optional[dict] = None, body: Optional[bytes] = None,
          ca_pem: str = "") -> tuple[int, bytes]:
    ctx, _ = _ctx(ca_pem)
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        # internal services are reached directly, never through an HTTP(S)_PROXY set in the environment
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
        with opener.open(req, timeout=TIMEOUT) as r:
            return r.status, r.read(65536)
    except urllib.error.HTTPError as e:
        return e.code, e.read(4096)


def _tcp(host: str, port: int) -> Optional[str]:
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT):
            return None
    except OSError as e:
        return str(e)


def _hostport(item: str, default: int) -> tuple[str, int]:
    item = item.strip()
    if item.startswith("["):
        h, _, p = item[1:].partition("]")
        return h, int(p.lstrip(":") or default)
    if item.count(":") == 1:
        h, p = item.split(":")
        return h, int(p)
    return item, default


def _basic(user: str, pw: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()


def _sigv4(method: str, url: str, region: str, ak: str, sk: str, query: str = "") -> dict:
    u = urllib.parse.urlsplit(url)
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    payload = hashlib.sha256(b"").hexdigest()
    headers = {"host": u.netloc, "x-amz-content-sha256": payload, "x-amz-date": amz}
    signed = ";".join(sorted(headers))
    canon = "\n".join([method, u.path or "/", query, "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)),
                       signed, payload])
    scope = f"{day}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + sk).encode()
    for part in (day, region, "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    headers["Authorization"] = f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}"
    del headers["host"]
    return headers


# ---------------------------------------------------------------------------------------------- checks
def check_wazuh(p: dict, s: Callable[[str], str]) -> list[tuple[bool, str]]:
    out = []
    for h in p.get("manager_hosts", []):
        host, _ = _hostport(h, 1514)
        for port in (1514, 1515):
            err = _tcp(host, port)
            out.append((err is None, f"manager {host}:{port} {'reachable' if err is None else 'not reachable: ' + err}"))
    ca = p.get("ca_pem", "")
    try:
        st, body = _http("POST", p["api_url"].rstrip("/") + "/security/user/authenticate",
                         {"Authorization": _basic(p.get("api_user", ""), s("api_password"))}, ca_pem=ca)
        tok = json.loads(body or b"{}").get("data", {}).get("token") if st == 200 else None
        out.append((bool(tok), f"manager API login: HTTP {st}"))
        if tok:
            st, body = _http("GET", p["api_url"].rstrip("/") + "/", {"Authorization": f"Bearer {tok}"}, ca_pem=ca)
            ver = json.loads(body or b"{}").get("data", {}).get("api_version", "?") if st == 200 else "?"
            out.append((st == 200, f"manager API version {ver}"))
    except (OSError, ValueError, ssl.SSLError) as e:
        out.append((False, f"manager API: {e}"))
    try:
        hdr = {"Authorization": _basic(p.get("indexer_user", ""), s("indexer_password"))} if p.get("indexer_user") else {}
        st, body = _http("GET", p["indexer_url"].rstrip("/") + "/", hdr, ca_pem=ca)
        ok = st == 200 or (st == 401 and not hdr)
        out.append((ok, f"indexer: HTTP {st}" + (" (reachable; no credentials given)" if st == 401 and not hdr else "")))
    except (OSError, ValueError, ssl.SSLError) as e:
        out.append((False, f"indexer: {e}"))
    return out


def check_kafka(p: dict, s: Callable[[str], str]) -> list[tuple[bool, str]]:
    out = []
    ctx, _ = _ctx(p.get("ca_pem", ""))
    for item in p.get("bootstrap_servers", []):
        host, port = _hostport(item, 9093)
        try:
            with socket.create_connection((host, port), timeout=TIMEOUT) as raw, \
                    ctx.wrap_socket(raw, server_hostname=host) as tls:
                out.append((True, f"broker {host}:{port} TLS OK ({tls.version()}, certificate verified by the given CA)"))
        except (OSError, ssl.SSLError) as e:
            out.append((False, f"broker {host}:{port}: {e}"))
    out.append((True, "the SASL login and the topic permissions are checked by the forwarders and the queue consumers at install"))
    return out


def check_object_store(p: dict, s: Callable[[str], str]) -> list[tuple[bool, str]]:
    out = []
    ep, region = p["endpoint"].rstrip("/"), p.get("region") or "us-east-1"
    for key, query in ((p.get("archive_bucket"), "object-lock="), (p.get("snapshot_bucket"), "versioning=")):
        if not key:
            continue
        url = f"{ep}/{key}"
        try:
            st, body = _http("GET", f"{url}?{query}", _sigv4("GET", url, region, s("access_key"), s("secret_key"), query),
                             ca_pem=p.get("ca_pem", ""))
            text = body.decode(errors="replace")
            if query.startswith("object"):
                ok = st == 200 and "Enabled" in text
                out.append((ok, f"bucket {key}: " + ("Object Lock on" if ok else f"Object Lock not on (HTTP {st})")))
            else:
                ok = st == 200
                out.append((ok, f"bucket {key}: " + ("reachable, versioning " + ("on" if "Enabled" in text else "off")
                                                     if ok else f"HTTP {st}")))
        except (OSError, ValueError, ssl.SSLError) as e:
            out.append((False, f"bucket {key}: {e}"))
    return out


def check_url(url: str, path: str, headers: Optional[dict] = None, ca_pem: str = "", label: str = "") -> tuple[bool, str]:
    try:
        st, _ = _http("GET", url.rstrip("/") + path, headers, ca_pem=ca_pem)
        return st == 200, f"{label or url}: HTTP {st}"
    except (OSError, ValueError, ssl.SSLError) as e:
        return False, f"{label or url}: {e}"


def run(comp: str, p: dict, secret: Callable[[str], str]) -> list[tuple[bool, str]]:
    if comp == "wazuh":
        return check_wazuh(p, secret)
    if comp == "kafka":
        return check_kafka(p, secret)
    if comp == "object-store":
        return check_object_store(p, secret)
    if comp == "monitoring":
        r = [check_url(p["prometheus_url"], "/-/ready", label="Prometheus ready")]
        if p.get("grafana_url"):
            r.append(check_url(p["grafana_url"], "/api/health", label="Grafana health"))
        return r
    if comp == "misp":
        return [check_url(p["url"], "/servers/getVersion", {"Authorization": secret("api_key"), "Accept": "application/json"},
                          label="MISP API with the key")]
    if comp == "dfir-iris":
        return [check_url(p["url"], "/api/ping", {"Authorization": f"Bearer {secret('api_key')}"}, label="IRIS API with the key")]
    if comp == "shuffle":
        u = urllib.parse.urlsplit(p["webhook_url"])
        err = _tcp(u.hostname or "", u.port or (443 if u.scheme == "https" else 80))
        return [(err is None, f"Shuffle host {u.hostname} " + ("reachable" if err is None else f"not reachable: {err}"))]
    if comp == "keycloak":
        return [check_url(p["issuer_url"], "/.well-known/openid-configuration", label="Keycloak realm discovery")]
    if comp == "openbao":
        r = [check_url(p["addr"], "/v1/sys/health", ca_pem=p.get("ca_pem", ""), label="health (unsealed, active)")]
        r.append(check_url(p["addr"], "/v1/auth/token/lookup-self", {"X-Vault-Token": secret("token")},
                           ca_pem=p.get("ca_pem", ""), label="token valid"))
        return r
    return [(False, f"no check for {comp}")]


# ---------------------------------------------------------------------------------------------- settings
def settings(comp: str, p: dict, nodes: list[dict], cluster_ca: str) -> list[dict]:
    """What to apply on the existing side, as titled blocks of text. nodes: registered nodes (hostname, ip, roles)."""
    ips = lambda role: [n["ip"] for n in nodes if role in n["roles"]]  # noqa: E731
    fwd = ips("log-pipeline") or ["<forwarder IPs, known once they register>"]
    mgr_consumers = ips("wazuh-server") + ips("wazuh-queue-consumer")
    if comp == "wazuh":
        return [
            {"title": "On each of your Wazuh managers: install the queue consumer",
             "text": "Run the node installer with the role wazuh-queue-consumer (remote install or exported script):\n"
                     "  sudo bash install.sh --role wazuh-queue-consumer ...\n"
                     "It installs Vector, reads the Kafka topic into /var/ossec/logs/siem-queue/ and adds a <localfile> "
                     "block plus logcollector.max_lines to cap the rate into analysisd. Nothing else in ossec.conf changes."},
            {"title": "Firewall on the managers",
             "text": "Allow 1514/tcp and 1515/tcp from the agent networks. Port 514 is not needed: syslog arrives through the queue."},
            {"title": "Agents", "text": "Agents installed by this cluster enroll to: " + ", ".join(p.get("manager_hosts", [])) + "."},
        ]
    if comp == "kafka":
        topic, group, user = p.get("topic", "siem-logs"), p.get("group", "siem-managers"), p.get("username", "siem")
        bs = ",".join(p.get("bootstrap_servers", []))
        return [
            {"title": "Create the topic",
             "text": f"kafka-topics.sh --bootstrap-server {bs} --command-config admin.properties --create --if-not-exists "
                     f"--topic {topic} --partitions 12 --replication-factor 3 --config min.insync.replicas=2 "
                     f"--config retention.ms=604800000"},
            {"title": "Create the SCRAM user",
             "text": f"kafka-configs.sh --bootstrap-server {bs} --command-config admin.properties --alter "
                     f"--add-config 'SCRAM-SHA-512=[password=<the password you entered>]' --entity-type users --entity-name {user}"},
            {"title": "Grant the minimum ACLs",
             "text": "\n".join([
                 f"kafka-acls.sh --bootstrap-server {bs} --command-config admin.properties --add --allow-principal User:{user} "
                 f"--operation Write --operation Describe --topic {topic}",
                 f"kafka-acls.sh --bootstrap-server {bs} --command-config admin.properties --add --allow-principal User:{user} "
                 f"--operation IdempotentWrite --cluster",
                 f"kafka-acls.sh --bootstrap-server {bs} --command-config admin.properties --add --allow-principal User:{user} "
                 f"--operation Read --operation Describe --topic {topic}",
                 f"kafka-acls.sh --bootstrap-server {bs} --command-config admin.properties --add --allow-principal User:{user} "
                 f"--operation Read --group {group}"])},
            {"title": "Firewall on the brokers",
             "text": "Allow the SASL_SSL listener from the forwarders (" + ", ".join(fwd) + ") and from the Wazuh managers"
                     + (" (" + ", ".join(mgr_consumers) + ")" if mgr_consumers else "") + "."},
        ]
    if comp == "object-store":
        return [
            {"title": "Buckets", "text": f"{p.get('archive_bucket')}: create with Object Lock enabled (GOVERNANCE, 90 days default "
                                         f"retention suggested).\n{p.get('snapshot_bucket')}: versioning on."},
            {"title": "Access policy", "text": "The access key needs s3:PutObject, s3:GetObject, s3:ListBucket on both buckets, "
                                               "and s3:DeleteObject on the snapshot bucket only (snapshot rotation)."},
            {"title": "Network", "text": "Allow HTTPS to the endpoint from the forwarders and the indexer nodes."},
        ]
    if comp == "monitoring":
        node_t = [{"targets": [f"{n['ip']}:9100"], "labels": {"hostname": n["hostname"]}} for n in nodes]
        vec_t = [{"targets": [f"{ip}:9598"]} for ip in ips("log-pipeline") + mgr_consumers]
        return [
            {"title": "prometheus.yml: add these scrape jobs",
             "text": "  - job_name: siem-nodes\n    file_sd_configs: [{files: ['/etc/prometheus/targets/siem-nodes.json']}]\n"
                     "  - job_name: siem-vector\n    file_sd_configs: [{files: ['/etc/prometheus/targets/siem-vector.json']}]"},
            {"title": "/etc/prometheus/targets/siem-nodes.json", "text": json.dumps(node_t, indent=2)},
            {"title": "/etc/prometheus/targets/siem-vector.json", "text": json.dumps(vec_t, indent=2)},
            {"title": "Alert rules", "text": "Download siem-alerts.yml from the report page (same rules as the bundled "
                                             "monitoring role: queue backlog, silent sources, forwarder down, disk, node down) "
                                             "and add it to rule_files."},
            {"title": "Network", "text": "Allow Prometheus to reach 9100/tcp on every node and 9598/tcp on the forwarders and managers."},
        ]
    if comp == "misp":
        return [{"title": "MISP", "text": "Nothing to change. The Wazuh master pulls IOC IPs every hour with this key; "
                                          "a user with the sync or read-only role is enough."}]
    if comp == "dfir-iris":
        return [{"title": "DFIR-IRIS", "text": "Nothing to change. Every Wazuh manager posts alerts of level 10 and above "
                                               "to /alerts/add with this key."}]
    if comp == "shuffle":
        return [{"title": "Shuffle", "text": "Every Wazuh manager posts alerts of level 10 and above to the webhook. "
                                             "Allow the managers to reach it."}]
    if comp == "keycloak":
        return [{"title": "Keycloak", "text": "Create an OIDC client (confidential) for Grafana with the redirect URI "
                                              "https://<monitoring host>:3000/login/generic_oauth."}]
    if comp == "openbao":
        return [{"title": "OpenBao or Vault", "text": f"Enable a KV v2 engine at '{p.get('mount', 'secret')}'. The token needs "
                                                      f"create and update on {p.get('mount', 'secret')}/data/siem/*. When the bootstrap "
                                                      "server is decommissioned, the cluster CA key and the secrets are written there."}]
    return []


def cluster_ca_note(cluster_ca: str) -> dict:
    return {"title": "Cluster CA", "text": cluster_ca}
