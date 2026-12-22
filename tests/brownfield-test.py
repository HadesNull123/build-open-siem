#!/usr/bin/env python3
"""Brownfield connection checks against real services ("I already have it").

Runs the same checks the wizard runs (server/siem_bootstrap/checks.py) against:
  - the Kafka brokers and a Wazuh manager of tests/pipeline-rig.sh (run `tests/pipeline-rig.sh up` first)
  - a throwaway Prometheus container (prom/prometheus)
  - a throwaway SeaweedFS S3 (chrislusf/seaweedfs) with an Object Lock bucket and a plain bucket
Each component gets a positive case and a negative case (wrong CA, wrong password, missing lock, bad URL),
and the generated settings for the existing side are checked for content.
The Wazuh API account defaults to the public default of the wazuh/wazuh-manager test image; set
RIG_WAZUH_API_USER / RIG_WAZUH_API_PASSWORD to use another one.
"""
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
from siem_bootstrap import checks  # noqa: E402

RIG = os.environ.get("RIG_DIR", "/tmp/bos-rig")
NET = "bos-rig"
PROM_IMG = os.environ.get("PROM_IMG", "prom/prometheus:latest")
SWFS_IMG = os.environ.get("SWFS_IMG", "chrislusf/seaweedfs:4.59")
results: list[tuple[bool, str]] = []


def sh(*a: str, check: bool = True) -> str:
    return subprocess.run(a, check=check, capture_output=True, text=True).stdout.strip()


def ip_of(name: str) -> str:
    return sh("docker", "inspect", name, "--format", "{{(index .NetworkSettings.Networks \"%s\").IPAddress}}" % NET)


def expect(want: bool, label: str, res: list[tuple[bool, str]]) -> None:
    got = all(ok for ok, _ in res)
    passed = got == want
    results.append((passed, label))
    print(("PASS  " if passed else "FAIL  ") + label)
    for ok, msg in res:
        print(f"        {'ok ' if ok else 'bad'} {msg}")


def direct(req: urllib.request.Request, timeout: int = 10):
    return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=timeout)


def wait_http(url: str, secs: int = 90) -> None:
    end = time.time() + secs
    while time.time() < end:
        try:
            direct(urllib.request.Request(url), 3)
            return
        except Exception:  # noqa: BLE001 - still starting
            time.sleep(2)
    raise SystemExit(f"{url} did not come up")


def s3_put(endpoint: str, path: str, ak: str, sk: str, extra: dict | None = None, body: bytes = b"") -> int:
    """PUT with SigV4 (the extra x-amz-* headers are signed too)."""
    import datetime, hashlib, hmac, base64  # noqa: E401
    from urllib.parse import urlsplit
    u = urlsplit(endpoint + path)
    now = datetime.datetime.now(datetime.timezone.utc)
    amz, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
    ph = hashlib.sha256(body).hexdigest()
    h = {"host": u.netloc, "x-amz-content-sha256": ph, "x-amz-date": amz, **{k.lower(): v for k, v in (extra or {}).items()}}
    if body:
        h["content-md5"] = base64.b64encode(hashlib.md5(body).digest()).decode()
    q = "&".join(sorted(p if "=" in p else p + "=" for p in u.query.split("&") if p))
    signed = ";".join(sorted(h))
    canon = "\n".join(["PUT", u.path, q, "".join(f"{k}:{h[k]}\n" for k in sorted(h)), signed, ph])
    scope = f"{day}/us-east-1/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])
    k = ("AWS4" + sk).encode()
    for part in (day, "us-east-1", "s3", "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    h["authorization"] = (f"AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, "
                          f"Signature={hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()}")
    del h["host"]
    try:
        with direct(urllib.request.Request(endpoint + path, data=body or None, method="PUT", headers=h)) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError:
        return 0          # not listening yet


def main() -> int:
    ca = open(f"{RIG}/certs/ca.crt").read()
    rogue = sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
               "-keyout", "/dev/null", "-subj", "/CN=Rogue CA", "-days", "1")
    brokers = [f"{ip_of(f'rig-kafka-{i}')}:9092" for i in (1, 2, 3)]
    mgr = ip_of("rig-mgr-1")

    # --- Kafka (existing queue)
    kp = {"bootstrap_servers": brokers, "username": "siem", "ca_pem": ca, "topic": "siem-logs", "group": "siem-managers"}
    expect(True, "Kafka: brokers reachable over TLS, certificate verified by the given CA", checks.run("kafka", kp, lambda _: "x"))
    expect(False, "Kafka: a CA that did not sign the brokers is refused", checks.run("kafka", {**kp, "ca_pem": rogue}, lambda _: "x"))
    blocks = checks.settings("kafka", kp, [{"hostname": "fwd-1", "ip": "10.0.0.5", "roles": ["log-pipeline"]},
                                           {"hostname": "wazuh-1", "ip": "10.0.0.6", "roles": ["wazuh-server"]}], ca)
    text = "\n".join(b["text"] for b in blocks)
    expect(True, "Kafka: settings for the existing side (topic, SCRAM user, ACLs naming the forwarders and managers)",
           [("--topic siem-logs" in text, "topic command"), ("SCRAM" in text.upper(), "SCRAM user"),
            ("acl" in text.lower(), "ACL commands")])

    # --- Wazuh (existing manager; the rig has no indexer, so the indexer URL points at the manager API port)
    user = os.environ.get("RIG_WAZUH_API_USER", "wazuh")
    pw = os.environ.get("RIG_WAZUH_API_PASSWORD", "wazuh")
    api_ca = sh("docker", "exec", "rig-mgr-1", "cat", "/var/ossec/api/configuration/ssl/server.crt")   # self-signed API cert
    wp = {"manager_hosts": [mgr], "api_url": f"https://{mgr}:55000", "api_user": user, "indexer_url": f"https://{mgr}:55000",
          "ca_pem": api_ca}
    res = checks.run("wazuh", wp, lambda k: pw if k == "api_password" else "")
    res = [r for r in res if not r[1].startswith("indexer")]
    expect(True, "Wazuh: 1514/1515 reachable, API login and version", res)
    res = checks.run("wazuh", wp, lambda k: "wrong-" + secrets.token_hex(4) if k == "api_password" else "")
    expect(False, "Wazuh: a wrong API password is reported", [r for r in res if "API" in r[1]])
    res = checks.run("wazuh", {**wp, "ca_pem": rogue}, lambda k: pw if k == "api_password" else "")
    expect(False, "Wazuh: an API certificate not signed by the given CA is refused", [r for r in res if "API" in r[1]])

    # --- Prometheus (existing monitoring)
    sh("docker", "rm", "-f", "bf-prom", check=False)
    sh("docker", "run", "-d", "--name", "bf-prom", "--network", NET, PROM_IMG)
    prom = f"http://{ip_of('bf-prom')}:9090"
    wait_http(prom + "/-/ready")
    expect(True, "Prometheus: ready endpoint answers", checks.run("monitoring", {"prometheus_url": prom}, lambda _: ""))
    expect(False, "Prometheus: a wrong URL is reported", checks.run("monitoring", {"prometheus_url": prom + "/nothing-here"}, lambda _: ""))
    blocks = checks.settings("monitoring", {"prometheus_url": prom},
                             [{"hostname": "fwd-1", "ip": "10.0.0.5", "roles": ["log-pipeline"]}], ca)
    text = "\n".join(b["text"] for b in blocks)
    expect(True, "Prometheus: scrape jobs generated for the new nodes", [("10.0.0.5" in text, "forwarder target listed"),
                                                                         ("job_name" in text, "scrape job")])

    # --- S3 object store (SeaweedFS) with Object Lock
    ak, sk = "AK" + secrets.token_hex(6).upper(), secrets.token_urlsafe(24)
    cfg = {"identities": [{"name": "siem", "credentials": [{"accessKey": ak, "secretKey": sk}], "actions": ["Admin", "Read", "Write", "List", "Tagging"]}]}
    os.makedirs("/tmp/bf-s3", exist_ok=True)
    with open("/tmp/bf-s3/s3.json", "w") as f:
        json.dump(cfg, f)
    os.chmod("/tmp/bf-s3/s3.json", 0o644)
    sh("docker", "rm", "-f", "bf-s3", check=False)
    sh("docker", "run", "-d", "--name", "bf-s3", "--network", NET, "-v", "/tmp/bf-s3/s3.json:/etc/s3.json:ro", SWFS_IMG,
       "server", "-s3", "-s3.config=/etc/s3.json", "-dir=/data")
    ep = f"http://{ip_of('bf-s3')}:8333"
    end = time.time() + 120
    while time.time() < end and s3_put(ep, "/siem-archive", ak, sk, {"x-amz-bucket-object-lock-enabled": "true"}) not in (200, 409):
        time.sleep(3)
    lock = (b"<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>"
            b"<Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>")
    print("        setup: lock config HTTP", s3_put(ep, "/siem-archive?object-lock", ak, sk, body=lock))
    print("        setup: plain bucket HTTP", s3_put(ep, "/siem-snapshots", ak, sk))
    print("        setup: bucket without lock HTTP", s3_put(ep, "/no-lock", ak, sk))
    op = {"endpoint": ep, "region": "us-east-1", "archive_bucket": "siem-archive", "snapshot_bucket": "siem-snapshots"}
    sec = {"access_key": ak, "secret_key": sk}
    expect(True, "S3: archive bucket has Object Lock, snapshot bucket reachable", checks.run("object-store", op, sec.get))
    expect(False, "S3: a bucket without Object Lock is refused as the archive",
           checks.run("object-store", {**op, "archive_bucket": "no-lock", "snapshot_bucket": ""}, sec.get))
    expect(False, "S3: a wrong secret key is reported",
           checks.run("object-store", op, {"access_key": ak, "secret_key": "wrong" + sk}.get))

    sh("docker", "rm", "-f", "bf-prom", "bf-s3", check=False)
    passed = sum(1 for ok, _ in results if ok)
    print(f"brownfield: {passed} passed, {len(results) - passed} failed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
