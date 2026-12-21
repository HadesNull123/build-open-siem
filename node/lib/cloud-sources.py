#!/usr/bin/env python3
"""Build the Wazuh manager configuration for cloud and SaaS log sources from an INI file.

Every source uses a module that ships with the Wazuh manager (its bundled Python already has the AWS, Azure and
Google libraries), so no extra service or queue is needed: the cloud side keeps the data (S3, Pub/Sub, Storage,
API retention) until the manager pulls it.

  cloud-sources.py template [--enable id,id]      print an INI template
  cloud-sources.py build INI OSSEC_DIR OUT_XML     write credential files and the <ossec_config> block
  cloud-sources.py enabled INI                     print the enabled source ids

Secrets stay on the manager: credential files are written under OSSEC_DIR/wodles/credentials with mode 0640
(root:wazuh); the INI file itself should be mode 0600.
"""
from __future__ import annotations

import configparser
import os
import pwd
import grp
import sys
from xml.sax.saxutils import escape

AWS_BUCKETS = {
    "aws-cloudtrail": "cloudtrail", "aws-vpcflow": "vpcflow", "aws-guardduty": "guardduty",
    "aws-config": "config", "aws-waf": "waf", "aws-alb": "alb", "aws-s3-access": "server_access",
}
SECTIONS = {
    "aws": ("Shared AWS credentials for every aws-* source. Leave the keys empty to use the instance role or an "
            "existing profile in /root/.aws/credentials.",
            {"aws_profile": "default", "aws_access_key_id": "", "aws_secret_access_key": "", "iam_role_arn": "",
             "regions": "", "interval": "10m"}),
    **{k: (f"S3 bucket with {v} logs.", {"bucket": "", "path": "", "only_logs_after": ""}) for k, v in AWS_BUCKETS.items()},
    "aws-cloudwatch": ("CloudWatch Logs groups, comma separated.", {"log_groups": ""}),
    "aws-inspector": ("Inspector findings (uses [aws] regions).", {}),
    "azure-log-analytics": ("App registration with Log Analytics Reader on the workspace.",
                            {"tenant_domain": "", "application_id": "", "application_key": "", "workspace_id": "",
                             "query": "AzureActivity", "tag": "azure-activity", "interval": "5m"}),
    "azure-graph": ("App registration with AuditLog.Read.All and Directory.Read.All.",
                    {"tenant_domain": "", "application_id": "", "application_key": "",
                     "query": "auditLogs/directoryAudits", "tag": "microsoft-entra_id", "interval": "5m"}),
    "azure-storage": ("Storage account holding exported diagnostic logs.",
                      {"account_name": "", "account_key": "", "container": "insights-operational-logs",
                       "content_type": "json_inline", "tag": "azure-activity", "interval": "5m"}),
    "gcp-pubsub": ("Cloud Logging sink -> Pub/Sub topic -> pull subscription. Google Workspace logs arrive the same way "
                   "once Workspace data sharing with Google Cloud is on. credentials_file = path of the service account "
                   "JSON key (roles/pubsub.subscriber) on this machine.",
                   {"project_id": "", "subscription": "", "credentials_file": "", "interval": "1m"}),
    "gcp-bucket": ("Cloud Storage bucket with access logs; service account with roles/storage.objectViewer.",
                   {"bucket": "", "credentials_file": "", "interval": "10m"}),
    "office365": ("App registration with ActivityFeed.Read (Office 365 Management APIs).",
                  {"tenant_id": "", "client_id": "", "client_secret": "", "api_type": "commercial",
                   "subscriptions": "Audit.AzureActiveDirectory,Audit.Exchange,Audit.SharePoint,Audit.General,DLP.All",
                   "interval": "1m"}),
    "ms-graph": ("App registration with SecurityAlert.Read.All, SecurityIncident.Read.All, IdentityRiskyUser.Read.All, "
                 "IdentityRiskEvent.Read.All.",
                 {"tenant_id": "", "client_id": "", "client_secret": "", "api_type": "global",
                  "security": "alerts_v2,incidents", "identity_protection": "riskyUsers,riskDetections",
                  "interval": "5m"}),
    "github": ("Organisation audit log; token with read:audit_log (GitHub Enterprise Cloud).",
               {"org_name": "", "api_token": "", "event_type": "all", "interval": "1m"}),
}
OPTIONAL = {"aws_profile", "aws_access_key_id", "aws_secret_access_key", "iam_role_arn", "regions", "path",
            "only_logs_after", "interval", "tag", "query", "content_type", "api_type", "subscriptions", "security",
            "identity_protection", "event_type", "container"}


def template(enable: set[str]) -> str:
    out = ["# Build Open SIEM: cloud and SaaS log sources pulled by the Wazuh manager.",
           "# Set enabled = yes on the sources you want, fill in their values, then run the installer again with --force.",
           "# Keep this file mode 0600: it holds credentials.", ""]
    for name, (doc, keys) in SECTIONS.items():
        out.append(f"# {doc}")
        out.append(f"[{name}]")
        if name != "aws":
            out.append(f"enabled = {'yes' if name in enable else 'no'}")
        out += [f"{k} = {v}" for k, v in keys.items()]
        out.append("")
    return "\n".join(out)


def load(path: str) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(interpolation=None)
    cp.read(path)
    return cp


def enabled(cp: configparser.ConfigParser) -> list[str]:
    return [s for s in cp.sections() if s in SECTIONS and s != "aws" and cp[s].getboolean("enabled", False)]


def check(cp: configparser.ConfigParser) -> list[str]:
    errors = []
    for s in enabled(cp):
        for k in SECTIONS[s][1]:
            if k not in OPTIONAL and not cp[s].get(k, "").strip():
                errors.append(f"[{s}] {k} is empty")
        cred = cp[s].get("credentials_file", "")
        if cred and not os.path.isfile(cred):
            errors.append(f"[{s}] credentials_file {cred} does not exist")
    return errors


def x(tag: str, value: str, ind: str = "    ") -> str:
    return f"{ind}<{tag}>{escape(value)}</{tag}>"


def secret_file(ossec: str, name: str, content: str) -> str:
    d = os.path.join(ossec, "wodles", "credentials")
    os.makedirs(d, mode=0o750, exist_ok=True)
    path = os.path.join(d, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w") as f:
        f.write(content)
    try:
        gid = grp.getgrnam("wazuh").gr_gid
        os.chown(d, 0, gid)
        os.chown(path, 0, gid)
    except KeyError:
        pass
    return path


def copy_secret(ossec: str, src: str, name: str) -> str:
    with open(src) as f:
        return secret_file(ossec, name, f.read())


def build(cp: configparser.ConfigParser, ossec: str) -> str:
    srcs = enabled(cp)
    blocks: list[str] = []
    aws = cp["aws"] if cp.has_section("aws") else {}
    aws_items = [s for s in srcs if s.startswith("aws-")]
    if aws_items:
        profile = aws.get("aws_profile", "default") or "default"
        if aws.get("aws_access_key_id") and aws.get("aws_secret_access_key"):
            profile = "siem"
            home = pwd.getpwnam("root").pw_dir
            os.makedirs(os.path.join(home, ".aws"), mode=0o700, exist_ok=True)
            cred = os.path.join(home, ".aws", "credentials")
            other = configparser.ConfigParser(interpolation=None)
            other.read(cred)
            other["siem"] = {"aws_access_key_id": aws["aws_access_key_id"],
                             "aws_secret_access_key": aws["aws_secret_access_key"]}
            fd = os.open(cred, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                other.write(f)
        auth = [x("aws_profile", profile, "      ")]
        if aws.get("iam_role_arn"):
            auth.append(x("iam_role_arn", aws["iam_role_arn"], "      "))
        regions = aws.get("regions", "")
        b = ['  <wodle name="aws-s3">', x("disabled", "no"), x("interval", aws.get("interval", "10m") or "10m"),
             x("run_on_start", "yes"), x("skip_on_error", "yes")]
        for s in aws_items:
            c = cp[s]
            if s in AWS_BUCKETS:
                b.append(f'    <bucket type="{AWS_BUCKETS[s]}">')
                b.append(x("name", c["bucket"], "      "))
                b += auth
                if c.get("path"):
                    b.append(x("path", c["path"], "      "))
                if c.get("only_logs_after"):
                    b.append(x("only_logs_after", c["only_logs_after"], "      "))
                if regions:
                    b.append(x("regions", regions, "      "))
                b.append("    </bucket>")
            elif s == "aws-cloudwatch":
                b.append('    <service type="cloudwatchlogs">')
                b += auth
                b.append(x("aws_log_groups", c["log_groups"], "      "))
                if regions:
                    b.append(x("regions", regions, "      "))
                b.append("    </service>")
            elif s == "aws-inspector":
                b.append('    <service type="inspector">')
                b += auth
                if regions:
                    b.append(x("regions", regions, "      "))
                b.append("    </service>")
        b.append("  </wodle>")
        blocks.append("\n".join(b))

    azure = [s for s in srcs if s.startswith("azure-")]
    if azure:
        b = ['  <wodle name="azure-logs">', x("disabled", "no"), x("run_on_start", "yes"),
             x("interval", cp[azure[0]].get("interval", "5m") or "5m")]
        for s in azure:
            c = cp[s]
            if s in ("azure-log-analytics", "azure-graph"):
                path = secret_file(ossec, f"{s}.auth",
                                   f"application_id = {c['application_id']}\napplication_key = {c['application_key']}\n")
                tagname = "log_analytics" if s == "azure-log-analytics" else "graph"
                b += [f"    <{tagname}>", x("auth_path", path, "      "), x("tenantdomain", c["tenant_domain"], "      "),
                      "      <request>", x("tag", c.get("tag", "") or s, "        "),
                      x("query", c.get("query", ""), "        ")]
                if s == "azure-log-analytics":
                    b.append(x("workspace", c["workspace_id"], "        "))
                b += [x("time_offset", "1h", "        "), "      </request>", f"    </{tagname}>"]
            else:
                path = secret_file(ossec, f"{s}.auth",
                                   f"account_name = {c['account_name']}\naccount_key = {c['account_key']}\n")
                b += ["    <storage>", x("auth_path", path, "      "), x("tag", c.get("tag", "") or s, "      "),
                      f'      <container name="{escape(c.get("container", "insights-operational-logs"))}">',
                      x("blobs", ".json", "        "), x("content_type", c.get("content_type", "json_inline"), "        "),
                      x("time_offset", "1h", "        "), "      </container>", "    </storage>"]
        b.append("  </wodle>")
        blocks.append("\n".join(b))

    if "gcp-pubsub" in srcs:
        c = cp["gcp-pubsub"]
        cred = copy_secret(ossec, c["credentials_file"], "gcp-pubsub.json")
        blocks.append("\n".join(["  <gcp-pubsub>", x("pull_on_start", "yes"), x("interval", c.get("interval", "1m") or "1m"),
                                 x("project_id", c["project_id"]), x("subscription_name", c["subscription"]),
                                 x("credentials_file", cred), "  </gcp-pubsub>"]))
    if "gcp-bucket" in srcs:
        c = cp["gcp-bucket"]
        cred = copy_secret(ossec, c["credentials_file"], "gcp-bucket.json")
        blocks.append("\n".join(["  <gcp-bucket>", x("run_on_start", "yes"), x("interval", c.get("interval", "10m") or "10m"),
                                 '    <bucket type="access_logs">', x("name", c["bucket"], "      "),
                                 x("credentials_file", cred, "      "), "    </bucket>", "  </gcp-bucket>"]))
    if "office365" in srcs:
        c = cp["office365"]
        path = secret_file(ossec, "office365.secret", c["client_secret"])
        subs = [v.strip() for v in c.get("subscriptions", "").split(",") if v.strip()]
        blocks.append("\n".join(["  <office365>", x("enabled", "yes"), x("interval", c.get("interval", "1m") or "1m"),
                                 x("curl_max_size", "1M"), x("only_future_events", "yes"), "    <api_auth>",
                                 x("tenant_id", c["tenant_id"], "      "), x("client_id", c["client_id"], "      "),
                                 x("client_secret_path", path, "      "),
                                 x("api_type", c.get("api_type", "commercial") or "commercial", "      "),
                                 "    </api_auth>", "    <subscriptions>"]
                                + [x("subscription", v, "      ") for v in subs] + ["    </subscriptions>", "  </office365>"]))
    if "ms-graph" in srcs:
        c = cp["ms-graph"]
        b = ["  <ms-graph>", x("enabled", "yes"), x("only_future_events", "yes"), x("curl_max_size", "10M"),
             x("run_on_start", "yes"), x("interval", c.get("interval", "5m") or "5m"), x("version", "v1.0"),
             "    <api_auth>", x("client_id", c["client_id"], "      "), x("tenant_id", c["tenant_id"], "      "),
             x("secret_value", c["client_secret"], "      "), x("api_type", c.get("api_type", "global") or "global", "      "),
             "    </api_auth>"]
        for res, key in (("security", "security"), ("identityProtection", "identity_protection")):
            rels = [v.strip() for v in c.get(key, "").split(",") if v.strip()]
            if rels:
                b += ["    <resource>", x("name", res, "      ")] + [x("relationship", r, "      ") for r in rels] + ["    </resource>"]
        b.append("  </ms-graph>")
        blocks.append("\n".join(b))
    if "github" in srcs:
        c = cp["github"]
        blocks.append("\n".join(["  <github>", x("enabled", "yes"), x("interval", c.get("interval", "1m") or "1m"),
                                 x("time_delay", "1m"), x("curl_max_size", "1M"), x("only_future_events", "yes"),
                                 "    <api_auth>", x("org_name", c["org_name"], "      "),
                                 x("api_token", c["api_token"], "      "), "    </api_auth>", "    <api_parameters>",
                                 x("event_type", c.get("event_type", "all") or "all", "      "), "    </api_parameters>",
                                 "  </github>"]))
    if not blocks:
        return ""
    return ("<!-- siem-installer:cloud BEGIN -->\n<ossec_config>\n" + "\n".join(blocks)
            + "\n</ossec_config>\n<!-- siem-installer:cloud END -->\n")


def main() -> None:
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    if a[0] == "template":
        en = set(a[2].split(",")) if len(a) > 2 and a[1] == "--enable" else set()
        print(template(en))
    elif a[0] == "enabled":
        print(" ".join(enabled(load(a[1]))))
    elif a[0] == "build":
        cp = load(a[1])
        errs = check(cp)
        if errs:
            print("\n".join(errs), file=sys.stderr)
            sys.exit(2)
        xml = build(cp, a[2])
        fd = os.open(a[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(xml)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
