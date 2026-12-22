"""Role catalogue, plan presets and data paths."""
from __future__ import annotations

import os
from pathlib import Path

DATA_DIR = Path(os.environ.get("SIEM_BOOTSTRAP_DATA", "/var/lib/siem-bootstrap"))
# Directory holding node/ (install.sh, lib, roles). Default: ../node relative to server/
NODE_DIR = Path(
    os.environ.get(
        "SIEM_NODE_DIR",
        str(Path(__file__).resolve().parent.parent.parent / "node"),
    )
)
STATIC_DIR = Path(__file__).resolve().parent / "static"

# List order = install order when a machine has several roles.
# ports: ports the role opens on the machine (used to refuse two roles with the same port)
# check_ports: ports the bootstrap server tries over TCP when verifying
# name: node name pattern in the cluster ({n} is the ordinal within the role)
ROLES: list[dict] = [
    {"id": "common", "title": "Base for every machine: chrony time sync, base tools (added automatically)", "name": "base-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "hardening", "title": "CIS OS hardening before installing (chosen at install time)", "name": "harden-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "wazuh-indexer", "title": "Wazuh indexer (log storage and search)", "name": "indexer-{n}",
     "ports": [9200, 9300], "check_ports": [9200]},
    {"id": "wazuh-server", "title": "Wazuh manager (decoders, rules, agent enrollment)", "name": "wazuh-{n}",
     "ports": [514, 1514, 1515, 1516, 55000], "check_ports": [1514, 1515, 55000]},
    {"id": "wazuh-dashboard", "title": "Wazuh dashboard (web UI)", "name": "dashboard-{n}",
     "ports": [443], "check_ports": [443]},
    {"id": "kafka", "title": "Kafka (log queue, KRaft, mutual TLS)", "name": "kafka-{n}",
     "ports": [9092, 9093], "check_ports": [9092]},
    {"id": "log-pipeline", "title": "Vector (collects syslog/Kafka logs, forwards to Wazuh, S3 archive)", "name": "vector-{n}",
     "ports": [6514, 8686], "check_ports": [6514]},
    {"id": "openbao", "title": "OpenBao (secrets management, Raft)", "name": "bao-{n}",
     "ports": [8200, 8201], "check_ports": [8200]},
    {"id": "keycloak", "title": "Keycloak (SSO, MFA)", "name": "keycloak-{n}",
     "ports": [8443, 9000], "check_ports": [8443]},
    {"id": "misp", "title": "MISP (threat intel, docker)", "name": "misp-{n}",
     "ports": [80, 443], "check_ports": [443]},
    {"id": "shuffle", "title": "Shuffle (SOAR, docker)", "name": "shuffle-{n}",
     "ports": [3001, 3443, 5001], "check_ports": [3443]},
    {"id": "dfir-iris", "title": "DFIR-IRIS (incident case management, docker)", "name": "iris-{n}",
     "ports": [443], "check_ports": [443]},
    {"id": "velociraptor", "title": "Velociraptor server (forensics, threat hunting)", "name": "velo-{n}",
     "ports": [8000, 8001, 8889], "check_ports": [8000, 8889]},
    {"id": "greenbone", "title": "Greenbone Community (vulnerability scanning, docker)", "name": "gvm-{n}",
     "ports": [9392], "check_ports": []},
    {"id": "warpgate", "title": "Warpgate (privileged access gateway, session recording)", "name": "warpgate-{n}",
     "ports": [8888, 2222, 33306, 55432], "check_ports": [8888]},
    {"id": "sensor", "title": "Suricata + Zeek network sensor (with Wazuh agent)", "name": "sensor-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "opencanary", "title": "OpenCanary (honeypot, with Wazuh agent)", "name": "canary-{n}",
     "ports": [21, 23, 80, 3306], "check_ports": [21], "needs_agent": True},
    {"id": "monitoring", "title": "Prometheus + Grafana (monitoring of the SIEM itself)", "name": "mon-{n}",
     "ports": [9090, 3000], "check_ports": [9090, 3000]},
    {"id": "prowler", "title": "Prowler (daily CIS checks of cloud and Kubernetes configuration)",
     "name": "prowler-{n}", "ports": [], "check_ports": []},
    {"id": "k8s", "title": "Kubernetes: Falco, Kyverno, Trivy Operator, Velero, Wazuh agent DaemonSet (runs on a machine with kubectl)",
     "name": "k8s-{n}", "ports": [], "check_ports": []},
    # ---- Added by the standards review ----
    {"id": "glpi", "title": "GLPI (IT asset management)", "name": "glpi-{n}", "ports": [8090], "check_ports": [8090]},
    {"id": "glpi-agent", "title": "GLPI Agent (sends this machine's inventory to GLPI)", "name": "glpi-agent-{n}",
     "ports": [], "check_ports": []},
    {"id": "netbox", "title": "NetBox (IPAM, network source of truth)", "name": "netbox-{n}", "ports": [8085], "check_ports": [8085]},
    {"id": "ciso-assistant", "title": "CISO Assistant Community (GRC, ISO 27001/NIST compliance)", "name": "grc-{n}",
     "ports": [8443], "check_ports": [8443]},
    {"id": "dns-rpz", "title": "Unbound DNS + RPZ (blocks malicious domains, DNS logs)", "name": "dns-{n}",
     "ports": [53], "check_ports": [53]},
    {"id": "sysmon-linux", "title": "Sysmon for Linux (process, network and file events)", "name": "sysmon-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "malware-scan", "title": "ClamAV + YARA (scheduled malware scans)", "name": "av-{n}",
     "ports": [], "check_ports": [], "needs_agent": True},
    {"id": "mail-security", "title": "Rspamd + ClamAV + parsedmarc (email protection, DMARC)", "name": "mail-{n}",
     "ports": [11332, 11333, 11334], "check_ports": [11332]},
    {"id": "canarytokens", "title": "Self-hosted Canarytokens (link, file and DNS decoys)", "name": "canarytokens-{n}",
     "ports": [80, 53], "check_ports": [80]},
    {"id": "harbor", "title": "Harbor (internal image registry, Trivy scanning)", "name": "harbor-{n}",
     "ports": [8445, 8880], "check_ports": [8445]},
    {"id": "dependency-track", "title": "OWASP Dependency-Track + Syft (SBOM, library vulnerabilities)", "name": "dtrack-{n}",
     "ports": [8081, 8082], "check_ports": [8081]},
    {"id": "appsec-tools", "title": "Semgrep CE, OWASP ZAP, Nuclei (application security testing)", "name": "appsec-{n}",
     "ports": [], "check_ports": []},
    {"id": "defectdojo", "title": "DefectDojo (central vulnerability management)", "name": "dojo-{n}",
     "ports": [8080, 8446], "check_ports": [8080]},
    {"id": "vaultwarden", "title": "Vaultwarden (password vault for the operations team)", "name": "vault-{n}",
     "ports": [8447], "check_ports": [8447]},
    {"id": "purple-team", "title": "MITRE Caldera + ATT&CK Navigator + Atomic Red Team (exercises)", "name": "purple-{n}",
     "ports": [8890, 4200], "check_ports": [8890, 4200]},
    {"id": "gophish", "title": "GoPhish (phishing exercises; barely maintained project)", "name": "gophish-{n}",
     "ports": [3333, 8091], "check_ports": [8091]},
    {"id": "oxidized", "title": "Oxidized (network device configuration backup)", "name": "oxidized-{n}",
     "ports": [8899], "check_ports": [8899]},
    {"id": "cloud-logs", "title": "Cloud and SaaS log sources pulled by the Wazuh manager (AWS, Azure, GCP, Microsoft 365, GitHub); put it on wazuh-1",
     "name": "cloud-{n}", "ports": [], "check_ports": []},
    {"id": "wazuh-agent", "title": "Wazuh agent only (extra machine to monitor)", "name": "agent-{n}",
     "ports": [], "check_ports": []},
    {"id": "log-shipper", "title": "Ship this machine's logs through a forwarder (rsyslog TLS to Vector) instead of direct", "name": "shipper-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "velociraptor-client", "title": "Velociraptor client (added automatically when the cluster has Velociraptor)", "name": "velo-client-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "hardening-post", "title": "Post-install hardening: tighten file permissions, re-run Lynis", "name": "harden-post-{n}",
     "ports": [], "check_ports": [], "auto": True},
    {"id": "selftest", "title": "Test role (only in test_mode)", "name": "selftest-{n}",
     "ports": [], "check_ports": [], "test_only": True},
]
ROLE_IDS = [r["id"] for r in ROLES]
# Roles that always run with Docker Compose; nodes with these roles use the "docker" hardening profile
DOCKER_ROLES = ["keycloak", "misp", "shuffle", "dfir-iris", "greenbone"]
# Roles with both install methods (native by default, docker with --deploy-mode docker)
DUAL_MODE_ROLES = ["kafka"]
ROLE_BY_ID = {r["id"]: r for r in ROLES}
WAZUH_ROLES = ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"]

# Machines per role following the deployment plan (small/medium scale).
# Several roles can share a machine as long as their ports do not clash.
PRESETS: dict[str, dict[str, int]] = {
    "lab": {"wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1},
    "small": {
        "wazuh-indexer": 3, "wazuh-server": 1, "wazuh-dashboard": 1,
        "keycloak": 1, "openbao": 1, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 1, "warpgate": 1, "sensor": 1,
        "opencanary": 3, "monitoring": 1, "k8s": 1, "prowler": 1,
    },
    "medium": {
        "wazuh-indexer": 5, "wazuh-server": 2, "wazuh-dashboard": 1,
        "kafka": 3, "log-pipeline": 2,
        "keycloak": 1, "openbao": 3, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 1, "warpgate": 1, "sensor": 2,
        "opencanary": 5, "monitoring": 1, "k8s": 1, "prowler": 1,
    },
    # Large: about 2,000 VMs, 300 GB/day or more. An installer estimate; measure against real logs.
    "large": {
        "wazuh-indexer": 9, "wazuh-server": 4, "wazuh-dashboard": 2,
        "kafka": 5, "log-pipeline": 4,
        "keycloak": 2, "openbao": 3, "misp": 1, "shuffle": 1, "dfir-iris": 1,
        "velociraptor": 1, "greenbone": 2, "warpgate": 2, "sensor": 4,
        "opencanary": 8, "monitoring": 1, "k8s": 3, "prowler": 1,
    },
}

DEFAULT_OPTIONS = {
    # Install the Wazuh agent on every machine (except the Wazuh manager) to monitor the SIEM itself
    "agent_on_all_nodes": True,
    # The bootstrap server tries TCP connections to each node's main ports when verifying
    "bootstrap_port_checks": True,
    # IP range allowed to send syslog to the Wazuh manager (port 514/tcp)
    "trusted_cidr": "10.0.0.0/8",
    # Internal NTP servers; empty means the chrony defaults
    "ntp_servers": [],
    # Skip the Wazuh installer minimum hardware checks (labs only)
    "wazuh_ignore_checks": False,
    # Install the OpenSearch Anomaly Detection plugin in the Wazuh indexer (experimental)
    "opensearch_anomaly_detection": False,
    # Allow registering roles that are not in the plan
    "allow_unplanned": False,
    # Default hardening when the node does not choose: None = ask the operator; True/False = apply/skip on every node
    "hardening_default": None,
    # Default CIS level: 1 (Level 1) or 2 (Level 2, stricter)
    "hardening_level": 1,
    # Enable the selftest role (for testing, installs nothing real)
    "test_mode": False,
    # Path of syslog/HTTP logs collected by the Vector forwarders:
    #   "auto"   = through Kafka when the plan has Kafka (medium/large), otherwise forwarder -> manager
    #   "kafka"  = always through Kafka (the plan must have Kafka)
    #   "direct" = forwarder -> manager even if Kafka exists (Kafka then only serves other uses)
    # Agents, cloud APIs and SaaS APIs never go through Kafka: see "Choosing the log path" in the README.
    "log_path": "auto",
    # Vector disk buffer per sink, in GB (keeps logs while the managers or Kafka are unreachable)
    "vector_buffer_gb": 20, "forwarder_max_eps": 0, "avg_event_bytes": 300,
    # Days alerts stay in the indexer before the ISM policy deletes them (the archive keeps raw logs longer)
    "hot_retention_days": 90,
    # Days of daily indexer snapshots to keep (only when an S3 snapshot repository is configured)
    "snapshot_retention_days": 30,
    # Warn when a disk of an indexer node is fuller than this (percent)
    "disk_alert_percent": 75,
}

# Optional log sources, chosen at export or with install.sh --sources. "cloud-logs" sources are pulled by the
# Wazuh manager's built-in modules (no extra hop); "log-pipeline" sources are extra Vector inputs.
SOURCES: dict[str, dict] = {
    "aws-cloudtrail": {"role": "cloud-logs", "title": "AWS CloudTrail (S3 bucket)"},
    "aws-vpcflow": {"role": "cloud-logs", "title": "AWS VPC Flow Logs (S3 bucket)"},
    "aws-guardduty": {"role": "cloud-logs", "title": "AWS GuardDuty findings (S3 bucket)"},
    "aws-config": {"role": "cloud-logs", "title": "AWS Config (S3 bucket)"},
    "aws-waf": {"role": "cloud-logs", "title": "AWS WAF logs (S3 bucket)"},
    "aws-alb": {"role": "cloud-logs", "title": "AWS ALB/ELB access logs (S3 bucket)"},
    "aws-s3-access": {"role": "cloud-logs", "title": "AWS S3 server access logs"},
    "aws-cloudwatch": {"role": "cloud-logs", "title": "AWS CloudWatch Logs groups"},
    "aws-inspector": {"role": "cloud-logs", "title": "AWS Inspector findings"},
    "azure-log-analytics": {"role": "cloud-logs", "title": "Azure Log Analytics workspace (activity, Defender, Sentinel tables)"},
    "azure-graph": {"role": "cloud-logs", "title": "Microsoft Entra ID audit and sign-ins (Graph)"},
    "azure-storage": {"role": "cloud-logs", "title": "Azure Storage blobs (exported diagnostic logs)"},
    "gcp-pubsub": {"role": "cloud-logs", "title": "Google Cloud Logging through Pub/Sub (also Google Workspace shared to Cloud Logging)"},
    "gcp-bucket": {"role": "cloud-logs", "title": "Google Cloud Storage access logs (bucket)"},
    "office365": {"role": "cloud-logs", "title": "Microsoft 365 / Office 365 audit (Management Activity API)"},
    "ms-graph": {"role": "cloud-logs", "title": "Microsoft Defender XDR alerts, incidents, Entra ID Protection (Graph)"},
    "github": {"role": "cloud-logs", "title": "GitHub organisation audit log"},
    "syslog-plain": {"role": "log-pipeline", "title": "Plain syslog UDP/TCP 5514 on the forwarders (devices without TLS)"},
    "http": {"role": "log-pipeline", "title": "HTTPS endpoint on the forwarders for JSON/NDJSON logs (port 8088, basic auth)"},
    "kafka-external": {"role": "log-pipeline", "title": "Topics from an external Kafka cluster"},
}

# Specific secrets shared with other roles to wire integrations (besides the owning role)
SECRET_SHARED: dict[str, list[str]] = {
    "dfir-iris/api_key": ["wazuh-server"],
    "misp/api_key": ["wazuh-server", "sensor"],
    "keycloak/grafana_client_secret": ["monitoring"],
    "shuffle/api_key": ["wazuh-server"],
}

SECRET_GROUPS = {
    "common": "*",
    "wazuh": WAZUH_ROLES,
}

# Tool groups for predefined combined scripts (all-in-one for one subsystem)
EXPORT_GROUPS: dict[str, list[str]] = {
    "wazuh-all-in-one": ["wazuh-indexer", "wazuh-server", "wazuh-dashboard"],
    "soar-ir": ["shuffle", "velociraptor"],
    "identity-access": ["keycloak", "openbao", "warpgate"],
    "network-sensor": ["sensor"],
    "threat-intel": ["misp"],
    "cloud-posture": ["prowler"],
    "cloud-logs": ["cloud-logs"],
    "kubernetes-security": ["k8s"],
    "monitoring": ["monitoring"],
    "asset-grc": ["glpi", "netbox"],
    "devsecops": ["dependency-track", "appsec-tools"],
    "vuln-management": ["defectdojo", "greenbone"],
    "email-security": ["mail-security"],
    "purple-team": ["purple-team"],
}

# Rollout phases from the deployment plan (used for grouping in the UI and README)
PHASES: dict[str, int] = {
    "common": 0, "hardening": 0, "glpi": 0, "glpi-agent": 0, "netbox": 0, "ciso-assistant": 0, "keycloak": 0,
    "wazuh-indexer": 1, "wazuh-server": 1, "wazuh-dashboard": 1, "wazuh-agent": 1, "kafka": 1, "log-pipeline": 1,
    "log-shipper": 1, "cloud-logs": 1, "monitoring": 1, "dns-rpz": 1, "sysmon-linux": 1, "malware-scan": 1,
    "k8s": 2,
    "sensor": 3, "opencanary": 3, "mail-security": 3, "canarytokens": 3,
    "greenbone": 4, "prowler": 4, "openbao": 4, "warpgate": 4, "harbor": 4, "dependency-track": 4,
    "appsec-tools": 4, "defectdojo": 4, "vaultwarden": 4,
    "misp": 5, "shuffle": 5, "dfir-iris": 5, "velociraptor": 5, "velociraptor-client": 5,
    "purple-team": 6, "gophish": 6, "oxidized": 6, "hardening-post": 6, "selftest": 0,
}
ALWAYS_IN_BUNDLE = ["common", "hardening", "hardening-post", "wazuh-agent"]
